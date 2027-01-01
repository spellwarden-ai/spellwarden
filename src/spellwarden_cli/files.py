"""The scan root and the file set (spec 6.4). Git first (tracked files with
their index modes, then untracked unignored files), a directory walk
otherwise. Listing reads metadata only, never file content (plan P12).
`StagedIndex` (1.19.0, `scan --staged`) is the other file set: the git index
alone, every file read from its staged blob."""
from __future__ import annotations

import errno
import os
import posixpath
import re
import stat
import subprocess
import sys
import threading
import weakref
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field, replace

from spellwarden_scan import bytecode, containers, identity
from spellwarden_scan._unicode import normal_form

from spellwarden_cli import clients, dependency_folders, distant_links, instruction_files, nested_repositories, paths
from spellwarden_cli.report import Notice
from spellwarden_cli.settings import Settings, glob_match

FILE_MAX = 10 * 2**20
LINK_MAX = 4096  # the longest symbolic link target read (PATH_MAX on Linux)
SKIP_DIRS = (".git", *identity.SKIP_DIRS)
_NEVER_ENTERED = tuple(name for name in SKIP_DIRS if name not in dependency_folders.NAMES)
_GIT_TIMEOUT = 120


@dataclass(frozen=True)
class FileEntry:
    path: str
    size: int
    executable: bool
    tracked: bool
    # 1.34.0 (engine 1.34.0 spec 9, D67): a file over `FILE_MAX` and within `containers.DOCUMENT_FILE_MAX` that has a document
    # name and starts as a ZIP (`containers.document_candidate`); `FileSet.read` reads it at that size. Only a skill's package
    # reads it (`discover._oversize_files`); anywhere else it is what a file over `FILE_MAX` was.
    document: bool = False
    # 2.3.0: listed only because the setting `dependency_folders` has the dependency folders read (`FileSet.opened_dirs`)
    added: bool = False


@dataclass(frozen=True)
class LinkEntry:
    """A listed symbolic link: index mode `120000`, or a link in the working tree (a linked directory too). Never read
    as a file; discovery follows one at an agent-content path or inside a skill package or local plugin directory
    (spec 6.4, 6.5) and reports every other as `symlink_skipped`."""
    path: str
    tracked: bool
    added: bool = False  # as `FileEntry.added`; on Windows such a link can be a junction


@dataclass(frozen=True)
class FileSet:
    root: str
    entries: tuple[FileEntry, ...]
    repo_prefix: str | None  # `git rev-parse --show-prefix`: "" at the top, "sub/dir/" below it, None outside git
    notices: tuple[Notice, ...]
    errors: tuple[Notice, ...]
    links: tuple[LinkEntry, ...] = ()
    # O3 spec 6.6, P48: what the connected gate needs to say that a skill's package cannot be hashed as a forge archive
    # holds it. `skipped_dirs`: the SKIP_DIRS directories the walk did not enter (git mode lists them through the index,
    # so it records none); `deselected`: every path `include` or `exclude` dropped. Scan-root paths, sorted.
    skipped_dirs: tuple[str, ...] = ()
    deselected: tuple[str, ...] = ()
    # 1.16.1: the regular files over `FILE_MAX` that `include` and `exclude` keep, sorted. They are not read and not
    # entries; discovery decides what each one is: agent content left unread is the error `unreadable` (an incomplete
    # scan, docs/limits.md), any other file the notice `file_too_large`.
    too_large: tuple[str, ...] = ()
    # 1.19.0: the git index this file set was read from under `scan --staged` (`StagedIndex.fileset`), else None. With it, `read`
    # and `link_target` return the staged blobs, never the working tree's files.
    index: StagedIndex | None = field(default=None, compare=False, repr=False)
    # 1.33.0 (skill recall spec 7.9, R-SHIP): the `.pyc` files 1.32.0's listing did not list: those of a `__pycache__` directory
    # beside a listed `.py` file (both listings) and, in git mode, the ignored `.pyc` files directly in a directory that holds a
    # listed file. Never entries, so never hashed, never an identity or a lock input; discovery hands those inside a skill to the
    # engine as `unlisted`. `git_listed`: the entries came from git (untracked entries are then on disk, spec 3).
    caches: tuple[FileEntry, ...] = ()
    git_listed: bool = False
    caches_too_large: tuple[str, ...] = ()  # cache files over `FILE_MAX`, never in `too_large` (whose paths 1.32.0 decided)
    # 1.33.0 (verification r2, V1): a cache reached through a symbolic link (a linked `__pycache__`, or a linked `.pyc` in one)
    # whose target lies inside the scan root is judged at the link's path, the file CPython loads, and read from its target:
    # `cache_targets` maps the link path to the target's scan-root path
    cache_targets: Mapping[str, str] = field(default_factory=dict, compare=False)
    # 1.33.0 (skill recall spec 3, R-SHIP, D34): outside git only, the scan-root directories that lie inside an installed-skill
    # location (`clients.installed_skill_locations`), "" when the scan root itself does: every file of a skill there is on disk
    installed: tuple[str, ...] = ()
    # 1.34.0 (spec 9): the paths of the entries with `document` set, read at `containers.DOCUMENT_FILE_MAX`
    documents: frozenset[str] = field(default_factory=frozenset, compare=False)
    # 1.46.0: submodules, nested repositories and linked worktrees git does not list the files of (`nested_repositories`); and,
    # only in the file set `joined` makes, the files of those folders. Every one of them has a notice in `notices`
    repositories: tuple[nested_repositories.Repository, ...] = ()
    borrowed: nested_repositories.Borrowed | None = field(default=None, compare=False, repr=False)
    # 2.3.0: the dependency folders (`dependency_folders.NAMES`) this listing left out, sorted, "." for the scan root itself:
    # those a walk passed, or in a git work tree those that hold something git ignores. `partly_listed`: the ones among them that
    # hold an entry or a link of this file set. They are only named: no hash depends on them, unlike on `skipped_dirs`
    dependency_dirs: tuple[str, ...] = ()
    partly_listed: frozenset[str] = frozenset()
    # 2.3.0: with the setting `dependency_folders` (`reads_dependency_folders`, true also when there was nothing to open) those
    # folders are entered at every depth. `opened_dirs`: the ones entered, sorted, as the disk has their names, "." for the scan
    # root. `dependency_dirs` then holds those that were not: the settings leave them out whole, or they cannot be opened. What
    # the setting adds is marked, so that whatever decides a hash can leave it out: the entries and links by `added`, and by
    # `added_unread` the paths of `deselected` and `too_large`, among them, once, a folder of another name that the settings leave
    # out whole. `skipped_dirs` holds what it holds without the setting
    opened_dirs: tuple[str, ...] = ()
    added_unread: frozenset[str] = frozenset()
    reads_dependency_folders: bool = False
    # 2.3.0: the `__pycache__` folders in `opened_dirs`, sorted, which `skipped_dirs` would name in a folder of another name
    opened_caches: tuple[str, ...] = ()

    @property
    def skip_names(self) -> tuple[str, ...]:
        """2.3.0: the names of the folders this listing enters nowhere."""
        return _NEVER_ENTERED if self.reads_dependency_folders else SKIP_DIRS

    @property
    def left_out_dirs(self) -> tuple[str, ...]:
        """2.3.0: the folders this listing passed and read nothing of, sorted."""
        if not self.reads_dependency_folders:
            return self.skipped_dirs
        return tuple(sorted({*self.skipped_dirs, *self.dependency_dirs} - set(self.opened_dirs)))

    def paths(self) -> frozenset[str]:
        return frozenset(entry.path for entry in self.entries)

    def read(self, path: str) -> bytes:
        limit = containers.DOCUMENT_FILE_MAX if path in self.documents else FILE_MAX
        if self.borrowed is not None:
            if path in self.borrowed.members:
                return self.borrowed.read(path, limit)
            if path in self.borrowed.contents:
                return self.borrowed.contents[path]
        if self.index is not None:
            return self.index.blob(path, limit)
        return paths.read_contained(self.root, path, max_bytes=limit)[0]

    def link_target(self, path: str) -> bytes:
        """The target text of the listed link `path`, at most `LINK_MAX` bytes (`paths.read_link`, or the staged blob)."""
        if self.borrowed is not None and path in self.borrowed.members:
            return self.borrowed.link_text(path, LINK_MAX)
        if self.index is not None:
            return self.index.link_text(path, LINK_MAX)
        return paths.read_link(self.root, path, max_bytes=LINK_MAX)

    def joined(self, contents: dict[str, bytes]) -> FileSet:
        """1.46.0: this file set with the files of `repositories` in their places, for discovery to say which of them are agent
        content. `contents` are the files it has read already. A path the repository lists itself stays the repository's."""
        borrowed = nested_repositories.Borrowed(self.root, self.repositories, contents)
        for path in {*self.paths(), *self.too_large, *(link.path for link in self.links)}:
            borrowed.members.pop(path, None)
        members = borrowed.members.values()
        entries = [FileEntry(m.path, m.size, m.executable, True) for m in members if not m.link and m.size <= FILE_MAX]
        skipped = [path for repository in self.repositories for path in repository.skipped]
        return replace(
            self, entries=tuple(sorted((*self.entries, *entries), key=lambda entry: entry.path)),
            links=tuple(sorted((*self.links, *(LinkEntry(m.path, True) for m in members if m.link)), key=lambda link: link.path)),
            too_large=tuple(sorted((*self.too_large, *(m.path for m in members if not m.link and m.size > FILE_MAX)))),
            skipped_dirs=tuple(sorted((*self.skipped_dirs, *skipped))), repositories=(), borrowed=borrowed)


class _GitFailed(Exception):
    pass


def work_tree_top(root: str) -> str | None:
    """The first directory at or above `root` holding `.git` (a directory, or a file starting `gitdir:`).
    Runs no git: the answer feeds `safe.directory`, which must be known before git is trusted."""
    current = os.path.abspath(root)
    while True:
        marker = os.path.join(current, ".git")
        if os.path.isdir(marker):
            return current
        if os.path.isfile(marker):
            try:
                with open(marker, "rb") as handle:
                    if handle.read(8) == b"gitdir: ":
                        return current
            except OSError:
                pass
        parent = os.path.dirname(current)
        if parent == current:
            return None
        current = parent


GIT_LAYOUT = "a folder at or above the scanned one, inside the repository, is laid out like a git repository of its own"


def git_layout(root: str, *, whole: bool = False) -> bool:
    """1.45.0: whether git, started in `root`, would take a folder of the checkout for its repository. git looks for `.git` at
    each directory on the way up, and also takes a directory that itself holds `HEAD`, `objects` and `refs`. Unlike `.git`, those
    can be committed: such a folder brings its own index, ignore rules and settings, so what git lists is what its author chose.
    `safe.bareRepository` refuses it from git 2.38 on; this holds for every git. It asks for less than git does (`HEAD` and
    one of the others) where the answer only decides where git is started. `whole` asks for what git needs, `HEAD` with
    `objects` and `refs` or with `commondir`: there the answer is a refusal, and a folder of pages named `HEAD` and `config`
    is no repository."""
    def is_layout(folder: str) -> bool:
        names = ("HEAD", "objects", "refs", "commondir", "config")
        held = {name for name in names if os.path.lexists(os.path.join(folder, name))}
        return "HEAD" in held and (len(held) > 1 if not whole else "commondir" in held or {"objects", "refs"} <= held)

    current = distant_links.real(root)
    while not os.path.lexists(os.path.join(current, ".git")):
        if is_layout(current):
            return True
        parent = os.path.dirname(current)
        if parent == current:
            return False
        current = parent
    return False


def find_git(platform: str = sys.platform, top: str | tuple[str, ...] | None = None) -> str | None:
    """The `git` of `PATH`, from its absolute directories only (1.36.0). `shutil.which` on Windows looks in the current directory
    first, and so does starting a bare `git`: a scan started inside a repository would run a `git.exe` the repository holds. An
    empty or relative entry of `PATH` names the current directory too, on every system, and is passed over. 1.46.0: so is an entry
    inside `top`, the work tree that is read (`npm run` puts `node_modules/.bin` first), or inside one of several."""
    tops = (top,) if isinstance(top, str) else top or ()
    names = [f"git{extension}" for extension in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(";") if extension
             ] if platform == "win32" else ["git"]
    for directory in os.environ.get("PATH", os.defpath).split(os.pathsep):
        directory = directory.strip('"') if platform == "win32" else directory
        if not os.path.isabs(directory) or not all(_outside(directory, one) for one in tops):
            continue
        for name in names:
            candidate = os.path.join(directory, name)
            if not distant_links.followed_away(candidate) and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
    return None


# Listing a work tree needs no object of another repository. A repository's own `.git/config` can still name a promisor remote for
# a tree it lacks, and git then fetches it by itself: over the network, or with a program the configuration names. With these,
# git leaves the tree out (a file of it that is on the disk is then listed as untracked) or fails, and the directory is walked.
# The staged index, the base revision and a request's changed paths are read without them: a partial clone may need its own remote
# there, and the commit or the CI job runs git on that repository anyway.
_NO_FETCH = {"GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": "none", "GIT_TERMINAL_PROMPT": "0"}


# 1.46.0: git says in the user's language which folder it could not open (`_UNOPENED`), so it is asked in English
_ENGLISH = {"LC_ALL": "C", "LANGUAGE": ""}


def _without_fetch(env: Mapping[str, str] | None) -> dict[str, str]:
    return {**(os.environ if env is None else env), **_NO_FETCH, **_ENGLISH}


# 1.46.0: a `.git` can come with the folder. The options of every git call the scanner makes: none of its hooks, no file system
# monitor, no remote helper that runs a command line, and no command near the name of one git does not find, which could be an
# alias of the folder (0 is the value every git knows). `--no-replace-objects` (`git_command`): no object is read in place of
# another.
GIT_OPTIONS = tuple(part for option in (
    "safe.bareRepository=explicit", "core.fsmonitor=false", f"core.hooksPath={os.devnull}", "protocol.ext.allow=never",
    "protocol.fd.allow=never", "maintenance.auto=false", "help.autocorrect=0") for part in ("-c", option))
# The transports a fetch may use: git's own. For any other address `x://` or `x::` git runs a program `git-remote-x`, which the
# folder's configuration would choose. A list the user set is the user's.
_TRANSPORTS = "file:git:http:https:ssh"
# What in a repository's own configuration names a program that a fetch starts, and the values of it that name none of the
# folder's: the credential helpers that come with git, the one of GitLab's runner, and the `ssh` of the system with a key, as
# GitHub's checkout writes it (`_systems_ssh`). For a helper `x` git runs `git credential-x`, and for an address `x://` `git
# remote-x`, and either may be an alias of the folder. The commands the scanner calls itself are git's own: no alias replaces one.
_FETCH_PROGRAM = re.compile(r"core\.(sshcommand|gitproxy|askpass|alternaterefscommand)|credential\.(.*\.)?helper"
                            r"|gc\.recentobjectshook|remote\..*\.(uploadpack|vcs)|hook\..*|alias\.(credential|remote)-.*", re.S)
_PROMISOR = re.compile(r"extensions\.partialclone|remote\..*\.(promisor|partialclonefilter)", re.S)
OTHER_WORK_TREE = "the repository's configuration names another folder as its work tree"
IN_A_SUBMODULE = "the folder lies in a submodule of the repository around it, which lists none of its files"
_HARMLESS = {
    "helper": re.compile(r"|cache( --timeout=\d+)?|store|osxkeychain|wincred|manager|manager-core|libsecret|" + re.escape(
        """!f(){ if [ "$1" = "get" ] ; then echo "password=${CI_JOB_TOKEN}" ; fi ; } ; f""")),
    "sshcommand": re.compile(
        r'(ssh|"?(/usr(/local)?)?/bin/ssh"?|(?i:"C:\\(Windows|Program Files)\\[\w \\-]*\\ssh\.exe"))'
        r'( -i ("(\$RUNNER_TEMP)?[^"`$\\\n]*"|[\w./~-]+)| -F /dev/null'
        r'| -o (StrictHostKeyChecking|CheckHostIP|IdentitiesOnly)=(yes|no)'
        r'| -o ("UserKnownHostsFile=(\$RUNNER_TEMP)?[^"`$\\\n]*"|UserKnownHostsFile=[\w./-]+))*'),
}
_OPEN_WARNING = b"could not open directory "
_UNOPENED = re.compile(rb"warning: could not open directory '(.*?)/?': ([^\n']*)(?:\n|\Z)", re.S)


def placed(env: Mapping[str, str] | None, top: str) -> dict[str, str]:
    """1.46.0: the environment of a git call on the work tree at `top`. Git gives the hooks of a linked worktree `GIT_DIR` alone,
    and then takes the folder it is started in for the top of the work tree. A call that may fetch looks for `ssh` and git's
    helpers on `PATH`, so an entry that names the folder, relative or in full, is left out there."""
    found = dict(os.environ if env is None else env)
    if found.get("GIT_DIR") and not found.get("GIT_WORK_TREE"):
        found["GIT_WORK_TREE"] = top
    if found.setdefault("GIT_ALLOW_PROTOCOL", _TRANSPORTS) != _NO_FETCH["GIT_ALLOW_PROTOCOL"] and "PATH" in found:
        found["PATH"] = os.pathsep.join(_outside(found["PATH"], top))
    return found


def _outside(path: str, top: str) -> list[str]:
    """The entries of `path`, a `PATH`, that are absolute and lie outside the work tree at `top`."""
    inside = _real(top)
    return [entry for entry in path.split(os.pathsep) if os.path.isabs(entry.strip('"'))
            and not distant_links.followed_away(entry.strip('"'))
            and not (_real(entry.strip('"')) + os.sep).startswith(inside.rstrip(os.sep) + os.sep)]


def _systems_ssh(command: str, env: Mapping[str, str], top: str) -> str:
    """`command`, a `core.sshCommand`, with the quoted full path of the `ssh` that `PATH` finds outside the work tree written as
    `ssh`: GitHub's checkout writes the path its runner found, wherever that is."""
    match = re.match(r'"([^"`$\n]+)"(.*)', command, re.S)
    if match is None or not os.path.isabs(match[1]):
        return command
    names = ("ssh.exe", "ssh") if sys.platform == "win32" else ("ssh",)
    for entry in _outside(env.get("PATH", os.defpath), top):
        for name in names:
            candidate = os.path.join(entry.strip('"'), name)
            if not distant_links.followed_away(candidate) and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                # as written: a `..` behind a link of the folder leads elsewhere for the shell than it does on paper
                same = os.path.normcase(candidate) == os.path.normcase(match[1])
                return "ssh" + match[2] if same else command
    return command


def fetch_program(executable: str, top: str, root: str, env: Mapping[str, str] | None) -> tuple[str | None, bool]:
    """1.46.0: the setting of the repository's own configuration that names a program for a fetch to start, None without one; and
    whether git fetches by itself the objects the repository lacks (a partial clone). A `.git` that came with the folder would
    start its program that way. What the user's or the system's configuration names is the user's choice, and so is the file
    GitLab's runner writes beside the checkout and names in it."""
    env = _without_fetch(env)
    beside = {_real(path) for path in (env.get("GLR_EXT_GIT_CONFIG_PATH"), env.get("CI_PROJECT_DIR", "") and
                                       f"{env['CI_PROJECT_DIR']}.tmp/.gitlab-runner.ext.conf") if path and os.path.isabs(path)}
    try:
        fields = _git(executable, top, root, "config", "--list", "--show-scope", "--show-origin", "-z", env=env).split(b"\0")
        found = [(origin, item) for scope, origin, item in zip(fields[::3], fields[1::3], fields[2::3], strict=False)
                 if scope in (b"local", b"worktree")]
    except _GitFailed:  # git before 2.26 does not say where a setting is from: the repository's own files are asked for alone
        found = [(b"", item) for item in _git(executable, top, root, "config", "--local", "--includes", "--list", "-z",
                                              env=env).split(b"\0")]
        extension = [item.lower() for _origin, item in found if item.lower().partition(b"\n")[0] == b"extensions.worktreeconfig"]
        if extension and extension[-1].partition(b"\n")[2] not in (b"false", b"no", b"off", b"0"):
            found += [(b"", item) for item in _git(executable, top, root, "config", "--worktree", "--includes", "--list", "-z",
                                                   env=env).split(b"\0")]
    program, partial = None, False
    for origin, item in found:
        key, _, value = item.decode("utf-8", "surrogateescape").partition("\n")
        folded = key.lower()
        partial = partial or _PROMISOR.fullmatch(folded) is not None
        if program is not None or _FETCH_PROGRAM.fullmatch(folded) is None:
            continue
        place = os.fsdecode(origin.removeprefix(b"file:"))
        if os.path.isabs(place) and _real(place) in beside:
            continue
        if folded == "core.sshcommand":
            value = _systems_ssh(value, env, top)
        harmless = _HARMLESS.get(folded.rpartition(".")[2])
        if harmless is None or harmless.fullmatch(value) is None:
            program = key
    return program, partial


def names_program(program: str) -> str:
    return f"the repository's own configuration names a program for git to fetch with: {nested_repositories.named(program)}"


def is_top(answer: bytes, top: str) -> bool:
    """1.46.0: whether `git rev-parse --show-toplevel` answered with `top`. `core.worktree` can name another folder: git then
    lists that one, and what it says is not about the folder the scan was given."""
    said = os.fsdecode(answer.removesuffix(b"\n").removesuffix(b"\r"))
    return bool(said) and (_real(said) == _real(top) or _same_file(said, top))


def _tells_case(top: str) -> bool:
    """Whether the file system at `top` keeps names apart that differ in case only: `.GIT` is not there, or is by that name."""
    try:
        return not os.path.lexists(os.path.join(top, ".GIT")) or ".GIT" in os.listdir(top)
    except OSError:
        return False


def list_files(root: str, settings: Settings, *, git: str | None = None, platform: str = sys.platform,
               env: Mapping[str, str] | None = None, worktrees: bool = True, given: str | None = None,
               twins: bool = False) -> FileSet:
    """`git=None` looks git up on `PATH`; `git=""` disables it (the walk). Entries are sorted by path. Git runs with
    the explicit environment `env` (else a copy of ours; O3 invariant 2). 1.46.0: `worktrees=False` does not take the repository's
    word for which folders are its linked worktrees: each is then a nested repository like any other. `given` is `root` as the
    command line has it, for the commands the messages name. `twins` keeps two files whose names differ only in case, each by its
    own name, where a scan refuses both, and names a skipped `.git` below the top (`verify`). 2.3.0: with the setting
    `dependency_folders` the files are listed first as without it, and then what the dependency folders add (`_with_opened`)."""
    root = os.path.abspath(root)
    notices: list[Notice] = []
    errors: list[Notice] = []
    top = work_tree_top(root)
    executable = find_git(top=top or root) if git is None else git
    listed: list[tuple[str, str | None]] | None = None  # (path, index mode or None when untracked)
    prefix: str | None = None
    listed_by_git = False
    skipped: list[str] = []
    nested: list[nested_repositories.Found] = []
    unlisted: set[str] = set()  # the dependency folders git's listing left out, as the disk has their names
    if top is not None and executable:
        try:
            prefix, listed = _git_listing(executable, top, root, notices, errors, _without_fetch(env), skipped, nested, unlisted)
            listed_by_git = True
        except _GitFailed as exc:
            nested.clear()  # the walk enters every folder
            notices.append(Notice("git_unavailable", "", f"git could not list the files ({exc}); the directory was walked"))
    if listed is None:
        listed = _walk(root, notices, skipped, errors, metadata=twins)
        if top is not None:
            relative = os.path.relpath(root, top).replace(os.sep, "/")
            prefix = "" if relative == "." else relative + "/"
    if prefix is None:
        notices.append(Notice("upload_paths_scan_root", ".", "not inside a git repository: SARIF and Code Quality "
                                                             "paths are relative to the scan root, and code scanning or "
                                                             "Code Quality uploads need a scan inside a repository"))
    git_listed = listed_by_git
    # so far the folders that could not be opened; one the settings leave out is none of the scan's
    errors[:] = [error for error in errors if not error.path or not nested_repositories.left_out(error.path, settings)]
    entries, links, large = _entries(root, listed, platform, notices, errors, twins=twins)
    repositories: tuple[nested_repositories.Repository, ...] = ()
    if nested:
        linked = _LinkedWorktrees(executable or "", top or root, root, _without_fetch(env)) if worktrees else None
        repositories = nested_repositories.look(root, nested, settings, lambda path: selected(path, settings),
                                                linked if linked is not None else lambda _place: False,
                                                nested_repositories.base_of(given))
        notices.extend(nested_repositories.notice(repository) for repository in repositories)
    found = _narrowed(root, prefix, entries, links, large, notices, errors, settings, platform=platform, skipped=skipped)
    walked = [path for path in skipped if path.rpartition("/")[2] == "__pycache__"]  # verification r6 Z5
    listing = cache_listing(root, found.entries, git=git_listed, links=found.links, pycache=walked)
    refused = tuple(notice for notice in listing.refused if selected(notice.path, settings))
    unlisted.update(path for path in skipped if path.rpartition("/")[2] in dependency_folders.NAMES)
    named = {nested_repositories.shown(folder) for folder in unlisted}
    found = replace(found, dependency_dirs=tuple(sorted(named)), partly_listed=_partly_listed(named, found),
                    caches=tuple(entry for entry in listing.entries if selected(entry.path, settings)),
                    git_listed=git_listed, repositories=repositories, errors=found.errors + refused,
                    caches_too_large=tuple(path for path in listing.too_large if selected(path, settings)),
                    cache_targets={path: target for path, target in listing.targets.items() if selected(path, settings)},
                    installed=() if git_listed else installed_directories(root, os.environ if env is None else env, platform))
    if not settings.dependency_folders:
        return found
    opened = _open_folders(root, unlisted, {folder.real for folder in nested}, settings)
    return _with_opened(found, opened, {path for path, _mode in listed}, settings, platform, walked, twins=twins)


class _LinkedWorktrees:
    """1.46.0: whether a folder is a linked worktree of the scanned repository, or its main one. The repository says so, in
    `git worktree list`, asked once and only when there is a folder to ask about; what the folder's own `.git` says can only take
    that away (a clone put where a removed worktree was is still listed there). Never true when git cannot say."""

    def __init__(self, executable: str, top: str, root: str, env: Mapping[str, str]) -> None:
        self._asked = (executable, top, root, env)
        self._known: tuple[frozenset[str], str] | None = None

    def _listed(self) -> tuple[frozenset[str], str]:
        executable, top, root, env = self._asked
        try:
            common = os.fsdecode(_git(executable, top, root, "rev-parse", "--git-common-dir", env=env)).rstrip("\r\n")
            try:
                raw, end = _git(executable, top, root, "worktree", "list", "--porcelain", "-z", env=env), b"\0"
            except _GitFailed:  # git before 2.36 knows no -z
                raw, end = _git(executable, top, root, "worktree", "list", "--porcelain", env=env), b"\n"
        except _GitFailed:
            return frozenset(), ""
        found = [os.fsdecode(line.removeprefix(b"worktree ")) for line in raw.split(end) if line.startswith(b"worktree ")]
        return frozenset(_real(path) for path in found), _real(os.path.join(root, common))

    def __call__(self, place: str) -> bool:
        if self._known is None:
            self._known = self._listed()
        listed, common = self._known
        if _real(place) not in listed:
            return False
        marker = os.path.join(place, ".git")
        if os.path.islink(marker):
            return False
        if os.path.isdir(marker):
            return _real(marker) == common
        try:
            with open(marker, "rb") as handle:
                text = handle.read(LINK_MAX)
        except OSError:
            return False
        if not text.startswith(b"gitdir: "):
            return False
        own = _real(os.path.join(place, os.fsdecode(text[len(b"gitdir: "):].rstrip(b"\r\n"))))
        return os.path.dirname(own) == os.path.join(common, "worktrees")


def _real(path: str) -> str:
    return os.path.normcase(distant_links.real(path))


def _same_file(one: str, other: str) -> bool:
    try:
        return os.path.samefile(one, other)
    except OSError:
        return False


def tracked_paths(top: str, env: Mapping[str, str] | None = None, git: str | None = None) -> frozenset[str] | None:
    """1.33.0 (skill recall spec 7.8, the `scan --user` row): the absolute paths git tracks in the work tree at `top`, or None
    when git is missing or cannot list them."""
    executable = find_git(top=top) if git is None else git
    if not executable:
        return None
    try:
        _checked(executable, top, top, _without_fetch(env))
        raw = _git(executable, top, top, "ls-files", "-z", "--full-name", env=_without_fetch(env))
    except _GitFailed:
        return None
    return frozenset(os.path.normpath(os.path.join(top, *path.split("/")))
                     for path in raw.decode("utf-8", "replace").split("\0") if path)


def ignored_paths(top: str, directory: str, env: Mapping[str, str] | None = None, git: str | None = None) -> tuple[str, ...]:
    """1.37.0: what git ignores below `directory`, which lies in the work tree at `top`: paths relative to it with `/`, an ignored
    directory as one path that ends with `/`. Nothing when git is missing or cannot say: the directory is then read without git,
    as a listing is."""
    executable = find_git(top=top) if git is None else git
    if not executable:
        return ()
    try:
        _checked(executable, top, directory, _without_fetch(env))
        raw = _git(executable, top, directory, "ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory",
                   env=_without_fetch(env))
    except _GitFailed:
        return ()
    return tuple(path for path in raw.decode("utf-8", "replace").split("\0") if path)


def installed_directories(root: str, env: Mapping[str, str], platform: str = sys.platform) -> tuple[str, ...]:
    """1.33.0 (skill recall spec 3, R-SHIP, D34): the directories of the scan root `root` (absolute) that lie inside an
    installed-skill location of the user `env` names (`clients.installed_skill_locations`): `("",)` when the root itself does,
    else the scan-root path of each location below it; compared as written and with links resolved. `()` without a home."""
    home = clients.user_home(env, platform)
    if home is None:
        return ()
    found: set[str] = set()
    for location in clients.installed_skill_locations(home, clients.platform_of(platform), env):
        for here, there in ((root, location), (distant_links.real(root), distant_links.real(location))):
            if clients.relative_to(here, there) is not None:
                return ("",)
            below = clients.relative_to(there, here)
            if below is not None:
                found.add(below)
    return tuple(sorted(found))


def inside_installed(directory: str, installed: tuple[str, ...]) -> bool:
    """Whether the scan-root directory `directory` ("." for the root) lies in one of `installed` (`FileSet.installed`)."""
    return any(location == "" or directory == location or directory.startswith(location + "/") for location in installed)


def source_times(on_disk_caches: Collection[str], paths: Collection[str], where: Callable[[str], str]) -> dict[str, int]:
    """1.33.0 (owner decision D42, spec 25): for each cache of `on_disk_caches` that is a CPython cache of a source in `paths`
    (`bytecode.candidate`), the whole seconds of that source's modification time as `os.stat` gives it (following links, as
    CPython does) at the file path `where(source)`: the time CPython compares with the time the cache recorded. A source that
    cannot be stat'ed is left out, so its cache is judged by the size test alone (fail closed). Verification r7 AA13 (FX8): the
    paths in lower case (`bytecode.folded_paths`) are built once, not once for each cache."""
    listed = frozenset(paths)
    folded = bytecode.folded_paths(listed) if on_disk_caches else {}
    times: dict[str, int] = {}
    for path in sorted(on_disk_caches):
        found = bytecode.candidate(path, listed, True, folded)
        if found is None or found[0] != "cache" or found[1] is None or found[1] in times:
            continue
        try:
            times[found[1]] = int(os.stat(where(found[1])).st_mtime)
        except (OSError, ValueError, OverflowError):
            continue
    return times


def _skipped_below(path: str, skip: Collection[str]) -> bool:
    return any(part in skip for part in path.split("/")[:-1])


@dataclass(frozen=True)
class CacheListing:
    """`cache_listing`'s answer: the caches (`entries`, each at the path CPython loads it from), the paths over `FILE_MAX`, the
    link path -> target scan-root path of each cache reached through a link (`targets`), and the error `unreadable` for each
    link that leaves the scan root (`refused`)."""
    entries: tuple[FileEntry, ...] = ()
    too_large: tuple[str, ...] = ()
    targets: Mapping[str, str] = field(default_factory=dict)
    refused: tuple[Notice, ...] = ()


_LINK_WAY_OUT = ("remove the link or replace it with a copy, or leave it out with `exclude` in .spellwarden/config.yml")


def cache_listing(root: str, entries: Sequence[FileEntry], *, git: bool, links: Sequence[LinkEntry] = (),
                  pycache: Sequence[str] = (), skip: Collection[str] = SKIP_DIRS) -> CacheListing:
    """1.33.0 (skill recall spec 7.9, verification r6 Z5): the `.pyc` files of the `__pycache__` directory of every directory
    that holds a listed file or is an ancestor of one, and of each `__pycache__` a walk passed (`pycache`), and, with `git`,
    the `.pyc` files directly in each directory holding a listed file that the listing left out (ignored).
    Never below a directory with a name of `skip`; a file over `FILE_MAX` is named in `too_large` (agent content left unread
    is an error, docs/limits.md). `entries` and `links` are the listing's own files and links (a link it lists is handled as
    1.32.0 handles it).

    Links (verification r2, V1; review r1 F27): CPython follows a linked `__pycache__` and a linked cache file, so neither is
    skipped. One whose target lies inside the scan root is listed at the link's path and read from its target
    (`targets`); one whose target leaves the scan root is the error `unreadable` with its way out (`refused`), never a
    silent skip; one whose target is missing or a loop leads to nothing CPython can load and is left out. A cache is
    `tracked` only when git tracks both the link and its target: shipped content reached through a shipped link."""
    listed = [entry.path for entry in entries]
    known = set(listed) | {link.path for link in links}
    folded: dict[str, list[str]] = {}  # a case-insensitive file system opens `__pycache__` for `__PYCACHE__`: one file, one unit
    for known_path in known:
        folded.setdefault(known_path.lower(), []).append(known_path)
    tracked = {entry.path for entry in entries if entry.tracked} | {link.path for link in links if link.tracked}
    real_root = distant_links.real(root)
    directories: dict[str, bool] = {}
    for path in listed:
        if _skipped_below(path, skip):
            continue
        parent = path.rpartition("/")[0]
        here = parent
        while (here + "/" if here else "") + "__pycache__" not in directories:  # verification r6 Z5: and every ancestor's
            directories[(here + "/" if here else "") + "__pycache__"] = True
            if not here:
                break
            here = here.rpartition("/")[0]
        if git:
            directories.setdefault(parent, True)
    for directory in pycache:
        if not _skipped_below(directory, skip):
            directories[directory] = True
    caches: list[FileEntry] = []
    large: list[str] = []
    targets: dict[str, str] = {}
    refused: list[Notice] = []

    def inside(where: str) -> str | None:
        """The scan-root path of the real path of `where`, or None when it is missing, a loop or outside the scan root."""
        try:
            real = os.path.realpath(where, strict=True)
        except OSError:
            return None
        relative = os.path.relpath(real, real_root)
        if relative == os.curdir or relative == os.pardir or relative.startswith(os.pardir + os.sep) or os.path.isabs(relative):
            return None
        return relative.replace(os.sep, "/")

    for directory in sorted(directories):
        where = os.path.join(root, *directory.split("/")) if directory else root
        through: str | None = None  # the target directory's scan-root path when `directory` is a link
        try:
            if directory and stat.S_ISLNK(os.lstat(where).st_mode):
                through = inside(where)
                if through is None:
                    # a link the listing lists is refused by discovery as in 1.32.0 (`unsafe_path`), or skipped when dangling
                    if directory not in known and os.path.exists(where):
                        refused.append(Notice("unreadable", directory, "symbolic link to a directory outside the scan root; "
                                              "Python loads the compiled files below it, which were not read, so the scan is "
                                              f"incomplete: {_LINK_WAY_OUT}"))
                    continue
            with os.scandir(where) as listing:
                # any letter case (verification r5 Y15)
                names = sorted(item.name for item in listing if item.name.lower().endswith(".pyc"))
        except OSError:
            continue  # no such directory: nothing was compiled there
        for name in names:
            path = f"{directory}/{name}" if directory else name
            if path in known:
                continue
            full = os.path.join(root, *path.split("/"))
            if any(_same_file(full, os.path.join(root, *twin.split("/"))) for twin in folded.get(path.lower(), ())):
                continue
            try:
                info = os.lstat(full)
            except OSError:
                continue
            target = f"{through}/{name}" if through is not None else None
            if stat.S_ISLNK(info.st_mode):
                target = inside(full)
                if target is None:
                    if os.path.exists(full):
                        refused.append(Notice("unreadable", path, "symbolic link to a file outside the scan root; Python "
                                              f"loads it as a compiled file, which was not read, so the scan is incomplete: "
                                              f"{_LINK_WAY_OUT}"))
                    continue
                try:
                    info = os.stat(full)
                except OSError:
                    continue
            if not stat.S_ISREG(info.st_mode):
                continue
            if info.st_size > FILE_MAX:
                large.append(path)
                continue
            shipped = target is not None and target in tracked and (path in tracked or directory in tracked)
            caches.append(FileEntry(path, info.st_size, False, shipped))
            if target is not None:
                targets[path] = target
    return CacheListing(tuple(caches), tuple(large), targets, tuple(refused))


def _narrowed(root: str, prefix: str | None, entries: list[FileEntry], links: list[LinkEntry], large: list[str],
              notices: list[Notice], errors: list[Notice], settings: Settings, *, platform: str,
              skipped: list[str] | None = None, index: StagedIndex | None = None) -> FileSet:
    """The `FileSet` of what `include` and `exclude` keep, every path they dropped in `deselected` (both file sets)."""
    deselected = sorted({*(item.path for item in (*entries, *links) if not selected(item.path, settings)),
                         *(path for path in large if not selected(path, settings))})
    entries = [e for e in entries if selected(e.path, settings)]
    links = [link for link in links if selected(link.path, settings)]
    large = [path for path in large if selected(path, settings)]
    if platform == "win32" and any(not entry.tracked for entry in entries):
        notices.append(Notice("exec_bits_unknown", "", "Windows records no executable bit; untracked files were "
                                                       "judged not executable"))
    return FileSet(root, tuple(sorted(entries, key=lambda e: e.path)), prefix, tuple(notices), tuple(errors),
                   tuple(sorted(links, key=lambda link: link.path)), tuple(sorted(skipped or ())), tuple(deselected),
                   tuple(sorted(large)), index, documents=frozenset(entry.path for entry in entries if entry.document))


def selected(path: str, settings: Settings) -> bool:
    """Whether `include` and `exclude` keep the file `path`."""
    if settings.include and not any(glob_match(path, pattern) for pattern in settings.include):
        return False
    return not any(glob_match(path, pattern) for pattern in settings.exclude)


def git_command(executable: str, top: str, root: str, *args: str) -> list[str]:
    """`safe.bareRepository` (git 2.38 on; an older git ignores it) refuses a folder that `git_layout` passes over because of a
    `.git` in it that is none, such as an empty directory: git looks past that one."""
    return [executable, "--no-replace-objects", "-c", f"safe.directory={top.replace(os.sep, '/')}", *GIT_OPTIONS,
            "-C", root, *args]


def _checked(executable: str, top: str, start: str, env: Mapping[str, str] | None) -> None:
    """1.46.0: git, started in `start`, works on the work tree at `top` and on no other, else `_GitFailed`."""
    if not is_top(_git(executable, top, start, "rev-parse", "--show-toplevel", env=env), top):
        raise _GitFailed(OTHER_WORK_TREE)


def _listed_elsewhere(executable: str, top: str, prefix: bytes, listed: bytes, env: Mapping[str, str] | None) -> str | None:
    """1.46.0: why `listed`, the index below the folder `prefix` (from the top, ending in `/`), does not speak for what is on the
    disk there, None when it does. The folder may lie in a submodule whose files are there without a `.git` of their own, as in a
    copy or an archive, and git lists none of them. On a file system that ignores case the index may have the folder under
    another spelling: git then lists its files neither as tracked nor as untracked."""
    if not prefix or (_tells_case(top) and b"\t" + prefix in listed):
        return None

    def same(raw: bytes) -> str:
        return os.fsdecode(raw) if _tells_case(top) else identity.fold_skill_name(os.fsdecode(raw))

    parts = prefix.rstrip(b"/").split(b"/")
    above = {same(b"/".join(parts[:count])) for count in range(1, len(parts) + 1)}
    for record in _git(executable, top, top, "ls-files", "-z", "--stage", "--full-name", env=env).split(b"\0"):
        meta, _, path = record.partition(b"\t")
        if meta.startswith(_GITLINK_MODE.encode()) and same(path) in above:
            return IN_A_SUBMODULE
        if not path.startswith(prefix) and same(path).startswith(same(prefix)):
            return "the repository has the folder under a name in another case"
    return None


def _git(executable: str, top: str, root: str, *args: str, env: Mapping[str, str] | None = None,
         stdin: bytes | None = None, warnings: list[bytes] | None = None) -> bytes:
    """What git writes; what it writes to stderr is added to `warnings`."""
    if git_layout(root, whole=True):
        raise _GitFailed(GIT_LAYOUT)
    command = git_command(executable, top, root, *args)
    feed = {"input": stdin} if stdin is not None else {"stdin": subprocess.DEVNULL}
    try:
        done = subprocess.run(command, capture_output=True, check=False, timeout=_GIT_TIMEOUT,
                              env=placed(env, top), **feed)
    except (OSError, subprocess.SubprocessError) as exc:
        raise _GitFailed(type(exc).__name__) from exc
    if done.returncode != 0:
        first = done.stderr.decode("utf-8", "replace").strip().splitlines()
        raise _GitFailed(first[0] if first else f"exit {done.returncode}")
    if warnings is not None:
        warnings.append(done.stderr)
    return done.stdout


def _decode(raw: bytes, notices: list[Notice]) -> str | None:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        notices.append(Notice("non_utf8_path", raw.decode("utf-8", "backslashreplace"), "path is not valid UTF-8; skipped"))
        return None


def _spelled_as_on_disk(top: str, inside: str, names: dict[str, frozenset[str]] | None = None) -> bool:
    """Whether each folder of `inside` is written as the directory above it lists it. On a file system that ignores case a scan of
    `Skills` opens `skills`, but git compares names as they are written and would list nothing. `names` keeps what each directory
    holds from one question to the next."""
    names = {} if names is None else names
    current = distant_links.real(top)
    for name in inside.split("/"):
        try:
            if current not in names:
                names[current] = frozenset(os.listdir(current))
        except OSError:
            return False
        if name not in names[current]:
            return False
        current = os.path.join(current, name)
    return True


def _in_place(root: str, relative: bytes) -> str | None:
    """1.46.0: what stands on the disk where the index names a submodule: `link` or `file`, which an agent reads, else None."""
    try:
        mode = os.lstat(os.path.join(root, *os.fsdecode(relative).split("/"))).st_mode
    except (OSError, ValueError):
        return None
    return "link" if stat.S_ISLNK(mode) else "file" if stat.S_ISREG(mode) else None


def _found(raw: bytes, prefix: bytes, kind: str) -> nested_repositories.Found | None:
    """1.46.0: the folder git names as `raw` (from the top of the work tree), None when it lies outside the scan root. A name that
    is not UTF-8 is kept: the folder is looked at all the same."""
    if not raw.startswith(prefix) or raw == prefix:
        return None
    real = os.fsdecode(raw[len(prefix):])
    return nested_repositories.Found(nested_repositories.shown(real), real, kind)


def _unopened(said: bytes, prefix: bytes) -> list[Notice]:
    """1.46.0: the errors for the folders git could not open, from what it wrote to stderr. A name may hold a line break, and git
    cuts a long message: a warning that is not understood whole is an error too, for a folder without a name."""
    found = list(_UNOPENED.finditer(said))
    errors = [_unlisted(nested_repositories.shown(os.fsdecode(match[1].removeprefix(prefix))),
                        match[2].decode("utf-8", "replace")) for match in found]
    if said.count(_OPEN_WARNING) > len(found):
        errors.append(_unlisted("", "git does not say its whole name"))
    return errors


def _unlisted(path: str, reason: str) -> Notice:
    """1.46.0: a folder of the scan that cannot be listed. What it holds is content the scan left unread."""
    return Notice("unreadable", path, (
        f"a folder that cannot be listed ({reason}), so the files in it were not read and the scan is incomplete: let the scan "
        "read it, or leave it out with `exclude` in .spellwarden/config.yml"))


def _dependency_folder(path: str) -> str | None:
    """2.3.0: the outermost dependency folder on `path`, None without one. What lies in a `__pycache__` has a reading of its own
    (`cache_listing`), but for one inside a dependency folder: the first of these names decides."""
    parts = path.split("/")
    for count, name in enumerate(parts, 1):
        if name in dependency_folders.NAMES:
            return "/".join(parts[:count])
        if name == "__pycache__":
            return None
    return None


def _partly_listed(folders: Collection[str], found: FileSet) -> frozenset[str]:
    """Those of `folders` below which `found` holds an entry or a link."""
    if not folders:
        return frozenset()
    listed = [item.path for item in (*found.entries, *found.links)]
    holding = {_dependency_folder(path.rpartition("/")[0]) for path in listed} | ({"."} if listed else set())
    return frozenset(folder for folder in folders if folder in holding)


_GIT_VERSION = re.compile(rb"git version (\d+)\.(\d+)")
_LISTS_EVERY_IGNORED = (2, 32)  # an older git leaves out an ignored folder whose parent is untracked, and does not say so


def _git_version(answer: bytes) -> tuple[int, int] | None:
    """The first two numbers of what `git version` writes, None when they cannot be read."""
    match = _GIT_VERSION.match(answer)
    if match is None or max(len(match[1]), len(match[2])) > 6:
        return None
    return int(match[1]), int(match[2])


def _ignored_folders(root: str, raw: bytes, prefix: bytes) -> set[str]:
    """The dependency folders below the scan root `root` on the paths git ignores, `raw` as `ls-files --directory` writes them:
    from the top of the work tree, a folder with `/` at its end. A linked folder has none, and neither has a plain file of such a
    name, which is no folder."""
    found: set[str] = set()
    for ignored in raw.split(b"\0"):
        path = os.fsdecode(ignored[len(prefix):]) if ignored.startswith(prefix) else ""
        folder = _dependency_folder(path)
        if folder is None or folder in found:
            continue
        if folder == path:
            place = os.path.join(root, *path.split("/"))
            if not dependency_folders.is_link(place) or not os.path.isdir(place):
                continue
        found.add(folder)
    return found


def _passed_folders(root: str, apart: Collection[str]) -> set[str]:
    """The dependency folders a walk of `root` passes. It enters none of them, no `.git`, no `__pycache__`, no link and none of
    `apart`, the submodules and nested repositories. A folder it cannot open it passes over without a word."""
    found: set[str] = set()
    left = [""]
    while left:
        base = left.pop()
        try:
            with os.scandir(os.path.join(root, *base.split("/"))) as listing:
                for entry in listing:
                    path = base + entry.name
                    if not _is_folder(entry) or path in apart:
                        continue
                    if entry.name in dependency_folders.NAMES:
                        found.add(path)
                    elif entry.name not in SKIP_DIRS and not dependency_folders.is_link(entry.path):
                        left.append(path + "/")
        except OSError:
            continue
    return found


def _is_folder(entry: os.DirEntry[str]) -> bool:
    """A folder or a link to one."""
    try:
        return entry.is_dir()
    except OSError:
        return False


def _root_is_ignored(executable: str, top: str, prefix: bytes, env: Mapping[str, str] | None, case: Sequence[str]) -> bool:
    """Whether git ignores the scan root, the folder `prefix` from the top. The path starts with `./` and the variables that say
    how to read a pathspec are left out, so that it is taken as it is written. `-v` gives the pattern that decided: an
    older git counts a path that a pattern with `!` takes back among the ignored ones."""
    env = {name: value for name, value in (os.environ if env is None else env).items() if not name.endswith("_PATHSPECS")}
    try:
        said = _git(executable, top, top, *case, "check-ignore", "-v", "-z", "--stdin", env=env,
                    stdin=b"./" + prefix.rstrip(b"/") + b"\0").split(b"\0")
    except _GitFailed:  # also its answer for a folder that is not ignored
        return False
    return len(said) > 2 and not said[2].startswith(b"!")


def _unlisted_folders(executable: str, top: str, root: str, prefix: bytes, env: Mapping[str, str] | None, case: Sequence[str],
                      untracked: Callable[..., bytes], apart: Collection[str]) -> set[str]:
    """2.3.0: the dependency folders the listing of a git work tree leaves out, as the disk has their names. `untracked` is git's
    command for the untracked files, given more options. Where git cannot give the whole list, the folders are those a walk
    passes, and one that was read may be among them."""
    if any(name in dependency_folders.NAMES for name in os.fsdecode(prefix).split("/")) and _root_is_ignored(
            executable, top, prefix, env, case):
        return {"."}
    try:
        version = _git_version(_git(executable, top, top, "version", env=env))
        whole = version is not None and version >= _LISTS_EVERY_IGNORED
        folders = _ignored_folders(root, untracked("--ignored", "--directory"), prefix) if whole else None
    except _GitFailed:
        folders = None
    return _passed_folders(root, apart) if folders is None else folders


def _git_listing(executable: str, top: str, root: str, notices: list[Notice], errors: list[Notice], env: Mapping[str, str] | None,
                 skipped: list[str], nested: list[nested_repositories.Found],
                 unlisted: set[str]) -> tuple[str, list[tuple[str, str | None]]]:
    """The prefix of the scan root and `(path, index mode or None when untracked)` of its files. The tracked files come from the
    index whatever happens to the untracked ones: git needs a tracked `.gitignore` to list those, and one of a partial clone it
    may not fetch (`_NO_FETCH`) makes it fail. The directory is then walked for them, so ignored files are among them. In a folder
    that git would take for a repository (`git_layout`) git is started at `top` instead, and asked for this folder only. `nested`
    receives the submodules and nested repositories, whose files git does not list (1.46.0), and `unlisted` the dependency folders
    it leaves out; where the directory is walked for the untracked files they are in `skipped`."""
    only: tuple[str, ...] = ()
    start = root
    if git_layout(root):
        inside = os.path.relpath(distant_links.real(root), distant_links.real(top)).replace(os.sep, "/")
        if inside == ".." or inside.startswith("../") or os.path.isabs(inside) or not _spelled_as_on_disk(top, inside):
            raise _GitFailed(GIT_LAYOUT)
        prefix, only, start = os.fsencode(inside + "/"), ("--", inside), top
    else:
        prefix = _git(executable, top, root, "rev-parse", "--show-prefix", env=env).removesuffix(b"\n")
    _checked(executable, top, start, env)
    literal = ("--literal-pathspecs",) if only else ()  # the folder's name is no pattern, whatever GIT_*_PATHSPECS says
    staged = _git(executable, top, start, *literal, "ls-files", "-z", "--stage", "--full-name", *only, env=env)
    elsewhere = _listed_elsewhere(executable, top, prefix, staged, env)
    if elsewhere is not None:
        raise _GitFailed(elsewhere)
    # with `core.ignoreCase` git takes a file for a tracked one of the same letters in another case, and does not list it
    case = ("-c", "core.ignoreCase=false") if _tells_case(top) else ()
    said: list[bytes] = []

    def untracked(*more: str, warnings: list[bytes] | None = None) -> bytes:
        return _git(executable, top, start, *case, *literal, "ls-files", "-z", "--others", *more, "--exclude-standard",
                    "--full-name", *only, env=env, warnings=warnings)

    try:
        others = untracked(warnings=said)
    except _GitFailed as exc:
        notices.append(Notice("git_unavailable", "", f"git could not list the untracked files ({exc}); the directory was walked "
                                                     "for them, files that git ignores included"))
        others = None
    errors.extend(_unopened(b"".join(said), prefix))
    listed: dict[str, str | None] = {}
    submodules: dict[bytes, nested_repositories.Found] = {}
    for record in staged.split(b"\0"):
        if not record:
            continue
        meta, _, raw = record.partition(b"\t")
        mode = meta.split(b" ", 1)[0].decode("ascii", "replace")
        if mode == _GITLINK_MODE:  # a submodule is not entered
            folder = _found(raw, prefix, "submodule")
            if folder is not None and _in_place(top, raw) is None:
                submodules[raw] = folder
                continue
            mode = None  # a link or a file in its place is read like any other
        path = _decode(raw[len(prefix):], notices) if raw.startswith(prefix) else None
        if path is not None:
            listed.setdefault(path, mode)
    if others is None:
        walked = [path for path, _mode in _walk(root, notices, skipped, errors)]
        for path in walked:
            listed.setdefault(path, None)
        # the walk entered the folders that hold something; one it found nothing in is still named
        nested.extend(folder for folder in submodules.values() if not any(path.startswith(folder.path + "/") for path in walked))
    else:
        nested.extend(submodules.values())
    for raw in (others or b"").split(b"\0"):
        if not raw:
            continue
        if raw.endswith(b"/"):  # an untracked nested repository or a linked worktree is listed as a directory
            folder = _found(raw.rstrip(b"/"), prefix, "repository")
            if folder is not None:
                nested.append(folder)
            continue
        path = _decode(raw[len(prefix):], notices) if raw.startswith(prefix) else None
        if path is not None:
            listed.setdefault(path, None)
    if others is not None:
        apart = {folder.real for folder in nested}
        unlisted.update(_unlisted_folders(executable, top, root, prefix, env, case, untracked, apart))
    return nested_repositories.shown(os.fsdecode(prefix)), sorted(listed.items())


def _walk(root: str, notices: list[Notice], skipped: list[str], errors: list[Notice], *,
          metadata: bool = False) -> list[tuple[str, str | None]]:
    """`metadata`: a folder `.git` below the top is named in `skipped` too."""
    found: list[tuple[str, str | None]] = []

    def unopened(error: OSError) -> None:
        relative = nested_repositories.shown(os.path.relpath(error.filename or root, root).replace(os.sep, "/"))
        errors.append(_unlisted("" if relative == "." else relative, error.strerror or type(error).__name__))

    for directory, dirnames, filenames in os.walk(root, onerror=unopened, followlinks=False):
        base = os.path.relpath(directory, root).replace(os.sep, "/")
        base = "" if base == "." else base + "/"
        kept = []
        for name in sorted(dirnames):
            if name in SKIP_DIRS:
                if name != ".git" or (metadata and base):  # a repository's own metadata is no package content
                    skipped.append(base + name)
                continue
            if os.path.islink(os.path.join(directory, name)):
                found.append((base + name, None))  # a linked directory is a listed link, never entered (r2:F6)
                continue
            kept.append(name)
        dirnames[:] = kept
        for name in sorted(filenames):
            try:
                name.encode("utf-8")
            except UnicodeEncodeError:
                raw = os.fsencode(name)
                notices.append(Notice("non_utf8_path", base + raw.decode("utf-8", "backslashreplace"),
                                      "path is not valid UTF-8; skipped"))
                continue
            found.append((base + name, None))
    return found


@dataclass
class _Opened:
    """2.3.0: what a walk of the dependency folders found, each by its path from the scan root as the disk has it."""
    files: list[str] = field(default_factory=list)  # with the symbolic links that lead to no folder
    links: list[str] = field(default_factory=list)  # the links to a folder, on Windows the junctions too
    folders: list[str] = field(default_factory=list)  # the dependency folders entered, "." for the scan root
    closed: list[str] = field(default_factory=list)  # those left out by the settings, or not to be opened
    left_out: list[str] = field(default_factory=list)  # the other folders that the settings leave out whole
    caches: list[str] = field(default_factory=list)  # the `__pycache__` folders passed
    notices: list[Notice] = field(default_factory=list)
    errors: list[Notice] = field(default_factory=list)


def _open_folders(root: str, starts: Collection[str], apart: Collection[str], settings: Settings) -> _Opened:
    """2.3.0: walks the dependency folders `starts` as `_walk` walks any folder, and enters those inside them too. No link is
    followed, and none of `apart`, the submodules and nested repositories git named, is entered: a notice speaks for each."""
    found = _Opened()
    left: list[str] = []

    def meet(path: str) -> None:
        dependency = path == "." or path.rpartition("/")[2] in dependency_folders.NAMES
        if path != "." and dependency_folders.is_link(os.path.join(root, *path.split("/"))):
            found.links.append(path)
        elif _leaves_out(path, settings):
            (found.closed if dependency else found.left_out).append(path)
        else:
            left.append(path)

    for start in sorted(starts):
        meet(start)
    while left:
        folder = left.pop()
        dependency = folder == "." or folder.rpartition("/")[2] in dependency_folders.NAMES
        try:
            with os.scandir(os.path.join(root, *folder.split("/"))) as listing:
                held = sorted((entry.name, _is_folder(entry)) for entry in listing)
        except OSError as exc:
            found.errors.append(_unlisted(nested_repositories.shown(folder), exc.strerror or type(exc).__name__))
            if dependency:
                found.closed.append(folder)
            continue
        if dependency:
            found.folders.append(folder)
        base = "" if folder == "." else folder + "/"
        for name, is_folder in held:
            path = base + name
            if not is_folder:
                if nested_repositories.shown(name) == name:
                    found.files.append(path)
                else:
                    found.notices.append(Notice("non_utf8_path", base + nested_repositories.shown(name),
                                                "path is not valid UTF-8; skipped"))
            elif name == "__pycache__":
                found.caches.append(path)
            elif name != ".git" and path not in apart:
                meet(path)
    return found


def _leaves_out(folder: str, settings: Settings) -> bool:
    """Whether the settings leave out all that `folder` can hold. The scan root itself, ".", only an `exclude` for every file
    does: an `include` can reach something in it, and the folders below are asked about one by one."""
    if folder == ".":
        return any(pattern.strip("/") in ("**", "**/*") for pattern in settings.exclude)
    return nested_repositories.left_out(nested_repositories.shown(folder), settings)


def _with_opened(found: FileSet, opened: _Opened, listed: Collection[str], settings: Settings, platform: str,
                 walked: Sequence[str], *, twins: bool) -> FileSet:
    """2.3.0: `found`, the listing without the dependency folders, with what `opened` adds to it. Nothing of `found` changes: a
    path it has (`listed`, or a compiled file it reads beside its source) is not added, and one that differs from such a path only
    in case gives way. `walked` are the `__pycache__` folders the listing itself passed."""
    root = found.root
    unread = {notice.path for notice in found.notices if notice.code == "non_utf8_path"}
    known = {*listed, *(cache.path for cache in found.caches), *found.caches_too_large}

    def new(path: str) -> bool:
        shown = nested_repositories.shown(path)
        return path not in known and not (shown != path and shown in unread)

    errors = sorted(opened.errors, key=lambda error: error.path)
    notices = sorted(opened.notices, key=lambda notice: notice.path)
    paths_added = sorted(path for path in (*opened.files, *opened.links) if new(path))
    if not twins:
        kept = _beside_listed(root, paths_added, listed, errors)
        kept -= _colliding(sorted(kept), errors)
    else:
        kept = set(paths_added)
    folder_links = kept.intersection(opened.links)
    entries, links, large = _entries(root, [(path, None) for path in sorted(kept - folder_links)], platform, notices, errors,
                                     twins=True)
    links.extend(LinkEntry(path, False) for path in folder_links)  # a junction is a folder for `os.lstat`
    more = _narrowed(root, None, entries, links, large, notices, errors, settings, platform=platform)
    every = tuple(sorted((*found.entries, *(replace(entry, added=True) for entry in more.entries)), key=lambda e: e.path))
    all_links = tuple(sorted((*found.links, *(replace(link, added=True) for link in more.links)), key=lambda link: link.path))

    listing = cache_listing(root, every, git=found.git_listed, links=all_links, pycache=(*walked, *opened.caches),
                            skip=_NEVER_ENTERED)
    known.update(paths_added)
    caches = [replace(cache, added=True) for cache in listing.entries
              if cache.path not in known and selected(cache.path, settings)]
    caches_too_large = [path for path in listing.too_large if path not in known and selected(path, settings)]
    refused = [notice for notice in listing.refused if selected(notice.path, settings)]

    said = {(error.code, error.path) for error in found.errors}  # git may have named a folder that cannot be opened
    told = set(found.notices)
    deselected = {*more.deselected, *opened.left_out}
    closed = {nested_repositories.shown(folder) for folder in opened.closed}
    return replace(
        found, entries=every, links=all_links, documents=found.documents | more.documents,
        notices=found.notices + tuple(notice for notice in more.notices if notice not in told),
        errors=found.errors + tuple(error for error in (*more.errors, *refused) if (error.code, error.path) not in said),
        deselected=tuple(sorted({*found.deselected, *deselected})), too_large=tuple(sorted((*found.too_large, *more.too_large))),
        added_unread=frozenset({*deselected, *more.too_large} - {*found.deselected, *found.too_large}),
        # by directory and then by name, the order of `cache_listing`
        caches=tuple(sorted((*found.caches, *caches), key=lambda cache: cache.path.rpartition("/"))),
        caches_too_large=tuple(sorted((*found.caches_too_large, *caches_too_large), key=lambda path: path.rpartition("/"))),
        cache_targets={**{cache.path: listing.targets[cache.path] for cache in caches if cache.path in listing.targets},
                       **found.cache_targets},
        dependency_dirs=tuple(sorted(closed)), partly_listed=_partly_listed(closed, found),
        opened_dirs=tuple(sorted(opened.folders)), reads_dependency_folders=True, opened_caches=tuple(sorted(opened.caches)))


def _beside_listed(root: str, added: Sequence[str], listed: Collection[str], errors: list[Notice]) -> set[str]:
    """2.3.0: the paths of `added` but those that differ from one of `listed` only in case or Unicode form. Such a one is the
    error `case_collision`, unless it is the listed file itself, which the disk has under another spelling than the index."""
    if not added:
        return set()
    folded: dict[str, list[str]] = {}
    for path in listed:
        folded.setdefault(_folded(path), []).append(path)
    names: dict[str, frozenset[str]] = {}
    kept: set[str] = set()
    for path in added:
        twins = folded.get(_folded(path))
        if twins is None:
            kept.add(path)
        elif not any(_same_file(os.path.join(root, *twin.split("/")), os.path.join(root, *path.split("/")))
                     and not _spelled_as_on_disk(root, twin, names) for twin in twins):
            errors.append(_collision(path))
    return kept


def _folded(path: str) -> str:
    return normal_form("NFC", path).casefold()


def _collision(path: str) -> Notice:
    return Notice("case_collision", path, "another path differs only in case or Unicode form; "
                                          "a macOS or Windows checkout holds only one of them")


def _colliding(listed_paths: list[str], errors: list[Notice]) -> set[str]:
    """The paths that differ from another only in case or Unicode form, each the error `case_collision` (both file sets)."""
    folded: dict[str, list[str]] = {}
    for path in listed_paths:
        folded.setdefault(_folded(path), []).append(path)
    colliding = {path for group in folded.values() if len(group) > 1 for path in group}
    errors.extend(_collision(path) for path in sorted(colliding))
    return colliding


def _document_in_range(root: str, path: str, size: int) -> bool:
    """1.34.0 (spec 9 rules 2 and 3): `path`, of `size` bytes (over `FILE_MAX`), is a candidate for the larger document limit: a
    document name, within `DOCUMENT_FILE_MAX`, and the first bytes of a ZIP local header. A file that cannot be opened is no
    candidate: it stays in `too_large`, which is an error where it is agent content."""
    if size > containers.DOCUMENT_FILE_MAX or not containers.document_name(path):
        return False
    try:
        return containers.has_local_header(paths.read_prefix(root, path, 4))
    except (OSError, paths.UnsafePath):
        return False


def _is_text(root: str, path: str, info: os.stat_result, platform: str) -> bool:
    """1.46.0: whether `path`, which the index calls a link, is a plain file to be read as it stands. An agent reads the text in
    it, and a file planted under that name was judged in its place. On Windows a checkout holds links as such files, so there only
    an instruction file with a space in its text is one: a sentence. What else an agent loads takes several lines, and no name on
    Windows has a line break."""
    if not stat.S_ISREG(info.st_mode):
        return False
    if platform != "win32":
        return True
    if info.st_size > LINK_MAX:
        return False
    if instruction_files.format_of(path) is None:
        return False
    try:
        return re.search(rb"\s", paths.read_contained(root, path, max_bytes=LINK_MAX)[0].strip()) is not None
    except (OSError, paths.UnsafePath, paths.TooLarge):
        return False


def _entries(root: str, listed: list[tuple[str, str | None]], platform: str, notices: list[Notice],
             errors: list[Notice], *, twins: bool = False) -> tuple[list[FileEntry], list[LinkEntry], list[str]]:
    colliding = set() if twins else _colliding([path for path, _ in listed], errors)
    entries: list[FileEntry] = []
    links: list[LinkEntry] = []
    large: list[str] = []
    for path, mode in listed:
        if path in colliding:
            continue
        try:
            info = os.lstat(os.path.join(root, *path.split("/")))
        except FileNotFoundError:
            notices.append(Notice("file_missing", path, "listed by git but missing from the working tree; skipped"))
            continue
        except OSError as exc:
            errors.append(Notice("unreadable", path, f"cannot be read ({exc.strerror})"))
            continue
        # The index decides a tracked link; a checkout without links, as on Windows, holds a plain file of the target text.
        if stat.S_ISLNK(info.st_mode) or (mode == _LINK_MODE and not _is_text(root, path, info, platform)):
            links.append(LinkEntry(path, mode is not None))
            continue
        if not stat.S_ISREG(info.st_mode):
            continue
        document = False
        if info.st_size > FILE_MAX:  # not read; discovery says whether it is agent content (1.16.1)
            if not _document_in_range(root, path, info.st_size):
                large.append(path)
                continue
            document = True  # 1.34.0 (spec 9): listed, read at `DOCUMENT_FILE_MAX`; discovery decides who may read it
        if mode is not None:
            executable = mode == "100755"  # the index decides for tracked files, on every OS
        else:
            executable = platform != "win32" and bool(info.st_mode & 0o111)
        entries.append(FileEntry(path, info.st_size, executable, mode is not None, document))
    return entries, links, large


# --- 1.19.0: `scan --staged`, the git index as the file set -------------------------------------------------------------

_REGULAR_MODES = ("100644", "100755")
_LINK_MODE = "120000"
_GITLINK_MODE = "160000"
_OBJECT_ID = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
CONFLICT_MESSAGE = ("the index holds an unresolved merge conflict for this path, so it was not read: resolve the conflict and "
                    "stage the file")


class StagedUnavailable(Exception):
    """`scan --staged` cannot read the index (1.19.0): the scan root is not inside a git work tree, git is not found, or a git
    call failed. The message says which; the command reports it as the error `staged_unavailable` (exit 2)."""


@dataclass(frozen=True)
class IndexEntry:
    """One path of the index at stage 0 (1.19.0): its mode (`100644`, `100755` or `120000`), its blob's object id and size."""
    mode: str
    oid: str
    size: int


def _stop_batch(process: subprocess.Popen) -> None:
    """Ends a `git cat-file --batch` process: its input closed (git then exits), killed if it has not exited soon after."""
    for pipe in (process.stdin, process.stdout):
        try:
            if pipe is not None:
                pipe.close()
        except OSError:
            pass
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


class StagedIndex:
    """The git index of the work tree holding a scan root, read once (1.19.0, `scan --staged`): every path at stage 0 under the
    scan root with its mode, object id and size (`git ls-files -z --stage --full-name`, then one `git cat-file --batch-check`),
    and each blob read when it is asked for, through one `git cat-file --batch` process kept for the index's life (started at
    the first read, ended by `close`), as stored: no filter and no line-ending conversion, so the bytes are the same on every
    system. A staged scan so reads what would be committed whatever the working tree holds: no untracked file and no unstaged
    change, and a path removed from the index is not listed. Raises `StagedUnavailable`."""

    def __init__(self, root: str, *, git: str | None = None, env: Mapping[str, str] | None = None,
                 given: str | None = None) -> None:
        self.root = os.path.abspath(root)
        self._base = nested_repositories.base_of(given)
        self.env = dict(os.environ) if env is None else dict(env)
        top = work_tree_top(self.root)
        if top is None:
            raise StagedUnavailable("--staged needs a git repository.")
        executable = find_git(top=top) if git is None else git
        if not executable:
            raise StagedUnavailable("--staged needs git, and git was not found on PATH.")
        self.top = top
        self.executable = executable
        self.notices: list[Notice] = []
        self.submodules: list[nested_repositories.Repository] = []  # 1.46.0: named in a notice; the index holds no file of them
        try:
            program, partial = fetch_program(executable, top, self.root, self.env)
            if not partial or program is not None:  # nothing to fetch, or nothing may be fetched with that program
                self.env = _without_fetch(self.env)
            self._prefix = self._git("rev-parse", "--show-prefix").removesuffix(b"\n")
            self.prefix = nested_repositories.shown(os.fsdecode(self._prefix))
            _checked(executable, top, self.root, self.env)
            raw = self._git("ls-files", "-z", "--stage", "--full-name")
            elsewhere = _listed_elsewhere(executable, top, self._prefix, raw, self.env)
            if elsewhere is not None:
                raise _GitFailed(elsewhere)
            listed, self.conflicted = self._listing(raw)
            try:
                sizes = self._sizes(sorted({oid for _, oid in listed.values()}))
            except _GitFailed as exc:
                if not partial or program is None:
                    raise
                raise _GitFailed(f"{exc}, and {names_program(program)}") from exc
        except _GitFailed as exc:
            raise StagedUnavailable(f"--staged could not read the git index ({exc}).") from exc
        self.entries: dict[str, IndexEntry] = {path: IndexEntry(mode, oid, sizes[oid])
                                               for path, (mode, oid) in sorted(listed.items())}
        self._batch: subprocess.Popen | None = None
        self._batch_end: weakref.finalize | None = None  # ends the process if the index is dropped without `close`
        self._lock = threading.Lock()

    def close(self) -> None:
        """Ends the `git cat-file --batch` process, if one was started; a later read starts another."""
        with self._lock:
            self._end_batch()

    def __enter__(self) -> StagedIndex:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _end_batch(self) -> None:
        if self._batch_end is not None:
            self._batch_end()  # calls `_stop_batch` once
        self._batch = self._batch_end = None

    def _git(self, *args: str, stdin: bytes | None = None) -> bytes:
        return _git(self.executable, self.top, self.root, *args, env=self.env, stdin=stdin)

    def _listing(self, raw: bytes) -> tuple[dict[str, tuple[str, str]], tuple[str, ...]]:
        """The stage-0 paths under the scan root, scan-root-relative, with `(mode, object id)`; and the paths that have conflict
        stages only (an unresolved merge). A submodule (`160000`) is not entered: the index holds only the commit it is at."""
        staged: dict[str, tuple[str, str]] = {}
        unmerged: set[str] = set()
        for record in raw.split(b"\0"):
            if not record:
                continue
            meta, _, name = record.partition(b"\t")
            fields = meta.decode("ascii", "replace").split(" ")
            relative = _decode(name[len(self._prefix):], self.notices) if name.startswith(self._prefix) else None
            if relative is None or len(fields) != 3:
                continue
            mode, oid, stage = fields
            if _OBJECT_ID.fullmatch(oid) is None:
                raise _GitFailed("the index lists an object id git did not write")
            if stage != "0":
                unmerged.add(relative)
            elif mode == _GITLINK_MODE:
                self.submodules.append(nested_repositories.Repository(relative, "submodule", "index", base=self._base))
            else:
                staged[relative] = (mode, oid)
        return staged, tuple(sorted(unmerged - staged.keys()))

    def _sizes(self, oids: list[str]) -> dict[str, int]:
        """The size of each blob, from one `git cat-file --batch-check`."""
        if not oids:
            return {}
        answer = self._git("cat-file", "--batch-check", stdin="".join(f"{oid}\n" for oid in oids).encode("ascii"))
        sizes: dict[str, int] = {}
        for line in answer.decode("ascii", "replace").splitlines():
            fields = line.split(" ")
            if len(fields) == 3 and fields[2].isdigit():
                sizes[fields[0]] = int(fields[2])
        missing = [oid for oid in oids if oid not in sizes]
        if missing:
            raise _GitFailed(f"git cannot read {len(missing)} of the objects the index names")
        return sizes

    def _blob(self, entry: IndexEntry, shown: str) -> bytes:
        """The bytes of `entry`'s blob, from the index's one `git cat-file --batch` process (binary pipes, no shell). Raises
        `OSError` when git cannot give them; the process is then ended, since its output may be out of step, and the next read
        starts another. A read that takes longer than git's time limit ends the process too."""
        with self._lock:
            if self._batch is None:
                try:
                    self._batch = subprocess.Popen(git_command(self.executable, self.top, self.root, "cat-file", "--batch"),
                                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                                   env=placed(self.env, self.top))
                except (OSError, subprocess.SubprocessError) as exc:
                    raise OSError(errno.EIO, f"git cannot read the staged {shown} ({type(exc).__name__})") from exc
                self._batch_end = weakref.finalize(self, _stop_batch, self._batch)
            process = self._batch
            timer = threading.Timer(_GIT_TIMEOUT, process.kill)
            timer.start()
            try:
                process.stdin.write(f"{entry.oid}\n".encode("ascii"))
                process.stdin.flush()
                header = process.stdout.readline(256)
                fields = header.decode("ascii", "replace").rstrip("\n").split(" ")
                if len(fields) != 3 or fields[1] != "blob" or fields[2] != str(entry.size):
                    raise OSError(errno.EIO, f"git did not return the staged {shown}")
                content = process.stdout.read(entry.size)
                if len(content) != entry.size or process.stdout.read(1) != b"\n":
                    raise OSError(errno.EIO, f"git did not return the staged {shown}")
                return content
            except OSError as exc:
                self._end_batch()
                if exc.errno == errno.EIO:
                    raise
                raise OSError(errno.EIO, f"git cannot read the staged {shown} ({type(exc).__name__})") from exc
            finally:
                timer.cancel()

    def blob(self, path: str, max_bytes: int) -> bytes:
        """The staged bytes of the regular file `path` (scan-root-relative), what `FileSet.read` returns under `--staged`:
        `FileNotFoundError` when the index holds no such file, `paths.TooLarge` past `max_bytes`, `OSError` when git cannot
        give the blob."""
        entry = self.entries.get(path)
        if entry is None or entry.mode not in _REGULAR_MODES:
            raise FileNotFoundError(errno.ENOENT, "not a file of the index", path)
        if entry.size > max_bytes:
            raise paths.TooLarge(f"{path}: more than {max_bytes} bytes")
        return self._blob(entry, path)

    def link_text(self, path: str, max_bytes: int) -> bytes:
        """The target text of the staged symbolic link `path` (index mode `120000`), at most `max_bytes` bytes."""
        entry = self.entries.get(path)
        if entry is None or entry.mode != _LINK_MODE:
            raise paths.UnsafePath(f"{path}: not a symbolic link of the index")
        if entry.size > max_bytes:
            raise paths.TooLarge(f"{path}: link target longer than {max_bytes} bytes")
        return self._blob(entry, path)

    def read(self, relative: str, max_bytes: int) -> bytes:
        """The staged settings file, baseline or lock file `relative` (scan-root-relative), with the contract of
        `ci.RevisionSource.read`: `FileNotFoundError` when the index does not hold it, `paths.TooLarge` past `max_bytes`,
        `paths.UnsafePath` for a link, anything but a regular file, or a file of the index where a directory of the path is."""
        contained = paths.contain("", relative)
        parts = contained.split("/")
        for depth in range(1, len(parts)):
            above = "/".join(parts[:depth])
            if above in self.entries:
                raise paths.UnsafePath(f"{contained}: {above} is not a directory in the index")
        entry = self.entries.get(contained)
        if entry is None:
            raise FileNotFoundError(errno.ENOENT, "not in the index", contained)
        if entry.mode not in _REGULAR_MODES:
            raise paths.UnsafePath(f"{contained}: not a regular file in the index")
        if entry.size > max_bytes:
            raise paths.TooLarge(f"{contained}: more than {max_bytes} bytes")
        return self._blob(entry, contained)

    def _document_in_range(self, path: str, entry: IndexEntry) -> bool:
        """`_document_in_range` for a staged blob over `FILE_MAX`: its first bytes are read from the blob (git gives the whole
        blob, at most `DOCUMENT_FILE_MAX` of it, only for a document name)."""
        if entry.size > containers.DOCUMENT_FILE_MAX or not containers.document_name(path):
            return False
        try:
            return containers.has_local_header(self._blob(entry, path)[:4])
        except OSError:
            return False

    def fileset(self, settings: Settings) -> FileSet:
        """The file set of a staged scan: every regular file and link of the index under the scan root, the executable bit
        the index mode's, narrowed by `include` and `exclude`; a file over `FILE_MAX` is in `too_large` as in a working-tree
        scan, and a path with an unresolved merge conflict is the error `unreadable`."""
        notices = [*self.notices, *(nested_repositories.notice(submodule) for submodule in self.submodules)]
        errors = [Notice("unreadable", path, CONFLICT_MESSAGE) for path in self.conflicted]
        colliding = _colliding(list(self.entries), errors)
        entries: list[FileEntry] = []
        links: list[LinkEntry] = []
        large: list[str] = []
        for path, entry in self.entries.items():
            if path in colliding:
                continue
            if entry.mode == _LINK_MODE:
                links.append(LinkEntry(path, True))
            elif entry.mode in _REGULAR_MODES:
                if entry.size > FILE_MAX and not self._document_in_range(path, entry):
                    large.append(path)
                else:
                    entries.append(FileEntry(path, entry.size, entry.mode == "100755", True, entry.size > FILE_MAX))
        found = _narrowed(self.root, self.prefix, entries, links, large, notices, errors, settings, platform=sys.platform,
                          index=self)
        caches, targets = self._linked_caches(found)
        caches = tuple(entry for entry in caches if selected(entry.path, settings))
        return replace(found, caches=caches, cache_targets={e.path: targets[e.path] for e in caches}) \
            if caches else found

    def _linked_caches(self, found: FileSet) -> tuple[tuple[FileEntry, ...], dict[str, str]]:
        """1.33.0 (verification r2, V1): the staged `.pyc` files CPython loads through a staged `__pycache__` link beside a
        staged `.py` file, at the link's path, read from the target's staged blobs (`cache_targets`); the files are shipped
        (`tracked`). A link that leaves the scan root, or one with an absolute target, is left to discovery, which refuses it
        as in 1.32.0 (`unsafe_path`); the target's own files are read at their own paths as before."""
        directories = {posixpath.dirname(entry.path) for entry in found.entries if entry.path.endswith(".py")}
        by_directory: dict[str, list[FileEntry]] = {}
        for entry in found.entries:
            if entry.path.lower().endswith(".pyc"):  # any case (verification r5 Y15)
                by_directory.setdefault(posixpath.dirname(entry.path), []).append(entry)
        caches: list[FileEntry] = []
        targets: dict[str, str] = {}
        for link in found.links:
            parent, name = posixpath.split(link.path)
            if name != "__pycache__" or parent not in directories:
                continue
            try:
                text = self.link_text(link.path, LINK_MAX).decode("utf-8")
            except (OSError, paths.UnsafePath, paths.TooLarge, UnicodeDecodeError):
                continue
            target = posixpath.normpath(posixpath.join(parent, text.replace("\\", "/")))
            if text.startswith("/") or target == ".." or target.startswith("../"):
                continue
            for entry in by_directory.get("" if target == "." else target, ()):
                path = f"{link.path}/{posixpath.basename(entry.path)}"
                caches.append(FileEntry(path, entry.size, False, True))
                targets[path] = entry.path
        return tuple(caches), targets


__all__ = ["CONFLICT_MESSAGE", "FILE_MAX", "LINK_MAX", "SKIP_DIRS", "CacheListing", "FileEntry", "FileSet", "IndexEntry",
           "LinkEntry", "StagedIndex", "StagedUnavailable", "cache_listing", "inside_installed", "installed_directories",
           "list_files", "source_times", "tracked_paths", "work_tree_top"]
