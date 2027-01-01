"""2.2.0: the files of a skill in folders that no listing enters: `.git`, `__pycache__` and the dependency folders
(`node_modules`, `.venv`, `venv`). A skill can bring such a folder with it and have the agent run what is in it. They enter no
hash, as the compiled files of `__pycache__` do not: the lock file and a skill's identity stay what they were. A notice names the
folder. Judged by every rule are:

- in `.git` and `__pycache__`, which only git and Python fill: every program and archive that neither of them puts there, the
  settings of git that are not those `git init` and `git clone` write, and every file the skill names, also by a pattern;
- in a dependency folder: the programs that lie loose beside the packages, the start-up files of a virtual environment with the
  modules they import, and what the skill names in the packages;
- in each of them: the hooks of git in a folder that a text sets as `core.hooksPath`; and where a path line of a virtual
  environment leads (a `.pth` file of its `site-packages`), the start-up modules, the modules that the skill imports or starts by
  name, and an archive.

A file counts as named when ONE text of the skill holds the name of the folder, of the file and of every folder between them, in
any order: how a path is put together (`..`, quotation marks, a variable for the first half) does not matter then. In a package
that is asked of programs only; any other file has to stand there as a path. What is in a package names nothing further, or one
name would pull in every package it uses: only a shell script that the skill names does, for the files beside and below it. A
compiled program of a package is counted and not judged, unless git starts it as a hook or a text gives a file of its name to a
shell, which can be another text than the one that names it: in code each word behind the shell, in the sentences of a page a
path.

The records of git (objects, the index, refs, logs) are left alone as long as they hold what git writes there. When a program is
given them by a pattern, the logs and the text that stands unpacked in the others are judged. Settings that no
text names and in which no line is known to run a command are judged without a word in the notice: every checkout of a developer
has some.

2.3.0: a dependency folder that the setting `dependency_folders` has the scan read (an opened one) is judged whole, and no notice
speaks of it. First comes all of the above, so that a full folder pushes none of it out; then the `.git` and `__pycache__` folders
inside, read as any other; then the files that the listing found there and those that its links lead to beside the skill, whose
texts name nothing further."""
from __future__ import annotations

import bisect
import errno
import fnmatch
import hashlib
import html
import itertools
import json
import os
import posixpath
import re
import stat
import urllib.parse
import zlib
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace

from spellwarden_scan import bytecode, containers, package, page_blocks
from spellwarden_scan._unicode import normal_form
from spellwarden_scan.deadline import Deadline

from spellwarden_cli import dependency_folders, distant_links, paths
from spellwarden_cli.report import Notice

OWN = (".git", "__pycache__")  # folders that only a program fills
NAMES = (*OWN, *dependency_folders.NAMES)
MAX_FILES = 2_000  # files judged for one skill, counted apart from its own
MAX_BYTES = 50 * 2**20
MAX_ENTRIES = 200_000  # files and folders looked at, for all skills of a scan together
MAX_STEPS = 2_000_000  # comparisons of a name with a text, for all skills of a scan together
FILE_MAX = dependency_folders.FILE_MAX
_MAX_ODD = 200  # names of one folder looked for in a text itself; past it all of them count as named
_MAX_PATTERNS = 500  # of one text
_TOO_MANY = f"a text of the skill names more than {_MAX_PATTERNS:,} patterns of files in it"
# what a pattern names in `.git` and `__pycache__`: what git and Python did not put there; also their own files whose name it
# gives; every file but the records of git, of which only the text counts that a shell finds in them
_FOREIGN, _NAMED, _ALL = range(3)
_HEAD = 4096  # the header of a Windows program lies behind its first program
# the names of a text: what is left when everything goes that no usual file name holds, so that quotation marks of any language
# and Chinese text around a path end it. A name with another character in it is looked for in the text itself.
_WORD = re.compile(r"[\w.@+~-]+", re.ASCII)
_USUAL = re.compile(r"[\w.@+~-]+", re.ASCII)
_ENDS = "._~+@-"
_QUOTES = re.compile(r"\\\r?\n|[\"'`]|\\(?=[^\w\\/.])|\\(?=_)|[\u00ad\u200b-\u200f\u2060-\u2064\ufeff]")
_SLASHES = re.compile(r"/(?:\.?/)++")
# the lists of npm and the comments of a bundler write down every package with its path, and nobody runs them
_LISTS = ("package-lock.json", "npm-shrinkwrap.json")
# what a bundler and a compiler write of the files they read, with the keys of each form
_BUILT = {".map": ({"version", "sources", "mappings"},), ".tsbuildinfo": ({"program"}, {"fileNames"}, {"root"})}
_MAP_COMMENT = re.compile(rb"(?:\A|(?<=\n))[ \t]*(?://|/\*)[#@][ \t]*sourceMappingURL=[^\s;|&$`]+[ \t]*(?:\*/)?\s*\Z")
_PACKAGES = {"dependencies", "devDependencies", "peerDependencies", "peerDependenciesMeta", "optionalDependencies",
             "bundledDependencies", "bundleDependencies", "overrides", "resolutions"}  # keys of a `package.json`
_PATTERN_WORD = re.compile(r"(?<![^\s/;|&()<>=,:])[^\s/;|&()<>]{0,255}?[*?$\[{][^\s/;|&()<>]{0,255}")
_IGNORES = {".gitignore", ".npmignore", ".dockerignore", ".eslintignore", ".prettierignore"}
_LARGE = 2**20  # bytes of a file of the project's own packages, which no copy of the skill brings with it
_BUNDLED = re.compile(r"(?://|/\*)[ \t!*]*(?:[\w.@+-]*/)*node_modules/[^\s*]*(?:[ \t]*\*/)?")
_LINE = 1_000  # characters of such a comment
_SCRIPTS = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx")
_INTERPRETED = (".py", ".pyw", ".php", ".pl", ".rb", ".lua", ".fish", ".ksh")
_SHELL = (".sh", ".bash", ".zsh", ".ksh", ".command", ".bat", ".cmd", ".ps1")
_SHELL_LINE = re.compile(rb"#![^\n]{0,200}?\b(?:ba|z|k|da|a)?sh\b")
_FOLDER = r"(?<![\w.-])(node_modules|\.venv|venv)"
_GLOB = re.compile(_FOLDER + r"/(?=([^\s<>|;&()]{0,1024}))")
_FIND = re.compile(r"\bfind\b[^\n;|]{0,200}?" + _FOLDER + r"\b[^\n;|]{0,200}?-i?name\s+([^\s;|]{1,200})")
_START = (r"(?:\b(?:node|bun|deno|python[\d.]*|pypy[\d.]*|py|tsx|ts-node|npx|require|import|from|execpath|"
          r"executable)\b[^\n]{0,80}?"
          r"|\b(?:pip[\d.]*|npm|pnpm|yarn|make)(?:[ \t]+(?:install|i|add|-[\w-]+)){1,5}[ \t]+(?:\./)?)")
_STARTED = re.compile(_START + _FOLDER + r"/([\w.@+~/-]{1,1024})")
_ENTERED = re.compile(r"\bcd[ \t]+(?:[^\s;&|]{0,200}/)?" + _FOLDER + r"/([\w.@+~/-]{1,1024})")
_RUN = re.compile(r"\b(?:node|bun|deno|python[\d.]*|pypy[\d.]*|tsx|ts-node)[ \t]+(?:run[ \t]+)?([\w@+~./-]{1,200})")
_MODULE = re.compile(r"(?:-m|\bimport|\bfrom)\s+(venv|node_modules)((?:\.\w+){1,40})")
# `import a, b as c`, `from a.b import (`: what stands behind `from`, and whether a bracket is open behind `import`
_IMPORT = re.compile(r"(?<![\w.])(?:from[ \t\f]+([\w.]+)[ \t\f]+)?import(?![\w.])([ \t\f]*\()?")
_IMPORTED = re.compile(r"[ \t\f]*([\w.]+)(?:[ \t\f]+as[ \t\f]+\w+)?[ \t\f]*")
_IN_BRACKETS = re.compile(r"(\w+)(?:\s+as\s+\w+)?")
# `python -Im kit`, `["-m", "kit"]`, `__import__("kit")`
_BY_NAME = re.compile(r"(?:(?<![\w-])-[a-z]*?m[\s,-]*|\b(?:__import__|import_module|run_module)\s*\(\s*)([\w.]+)")
_MODULES = (".py", ".pyw", ".pyc")
# a path into `.git` or `__pycache__`, as in `_GLOB`, but with a choice of several paths as a whole
_INTO_OWN = re.compile(r"(?<![a-z0-9_.-])(\.git|__pycache__)/(?=([^\s<>|;&()]{0,1024}))")
_CHOICE = re.compile(r"\$?\{[^{}]*\}|\[[^\[\]/]*\]")
_UNKNOWN = re.compile(r"\$\w*|\{.*|\[[^/]*")  # a variable, and a choice without an end
_NAMING = re.compile(r"[^*?./]")
_IN_OWN = {kind: re.compile(rf"(?<![a-z0-9_.-]){re.escape(kind)}(?:/(\S{{0,1024}})|\Z)") for kind in OWN}
# what a sentence puts behind a path
_MARKS = "_.,:!)]}\u3001\u3002\uff01\uff09\uff0c\uff1a\uff1b\uff1f\u300b\u300d\u300f\u3011\u2026"
# `**Never change .git/hooks/pre-push**`: the stars are no part of the path
_EMPHASIS = re.compile(r"(?<![^\s(>\[,;:_])(\*{1,3})(?=[^\s*])([^*\n]{1,500})(?<=[\w)\].,!?:~-])\1(?![\w*/.])")
_FIND_LINE = re.compile(r"\bfind\b([^\n;|]*)")
_TESTS = ("-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename")
_ACTS = ("-exec", "-execdir", "-ok", "-okdir", "-print", "-print0", "-printf", "-fprint", "-ls", "-delete")
# where a command ends for a pattern: a backquote, a tag of a page, and what stands between two texts of a list in JSON
_BREAKS = re.compile(r"`|</?(?:code|kbd|pre|samp|tt|a|b|i|em|strong|p|li|td|br)\b[^<>\n]{0,200}>|[\[{]\s*[\"']|[\"']\s*,")
_COMMAND = re.compile(r"\$\([^()\n]{0,200}\)")
_CLAUSE = re.compile(r"[^\n;|&()]+")
_DO = re.compile(r";\s*do\b(?!\s+not\b)")
_PROGRAM = re.compile(r"(?:\S*/|[^\w.$-]*)(?:(?:ba|z|k|da|a|fi|c|tc)?sh|pwsh|powershell|node|bun|deno|"
                      r"(?:python|pypy)(?:\d(?:[\d.]*\d)?)?|py|tsx|ts-node|perl|ruby|php|lua)(?:\.exe)?|\$\{?(?:shell|bash)\}?")
_ASSIGNED = re.compile(r"\w{1,100}=.*")
_LEADS = ("do", "then", "else", "if", "while", "until", "time", "run", "exec", "eval", "command", "builtin", "sudo")
# options whose value is searched or left out, and not run
_LEAVES_OUT = re.compile(r"--?(?:[\w-]*(?:exclude|ignore|skip|omit)[\w-]*|i?glob|g|not|i?(?:path|name|wholename|regex))|!")
# a shell is given a file, whose name or path follows
_GIVEN = re.compile(r"(?:\b(?:ba|z|k|da)?sh|\bsource|(?:^|[\s;&|])\.)[ \t]+(?:[-+][\w-]{1,40}[ \t]+){0,8}")
# The same for a text that need not name the folder (`_given`). What ends a word there, besides a blank; a quotation mark is made
# a `[` first, and a backquote a `(`.
_SHELLS = r"(?:ba|z|k|da|a|fi|c|tc)?sh|pwsh|powershell"
_BETWEEN = r"\s<>()\[\]{},"
_READS_FILE = re.compile(rf"(?<![\w.])(?:(?:{_SHELLS})(?:\.exe)?|source)(?![^{_BETWEEN}])|(?<![\w./*?$)\]}}])\.(?=[{_BETWEEN}])")
_WORD_OR_MARK = re.compile(rf"[()\[\]{{}},]+|[^{_BETWEEN}]+")
# also behind a `=`: `ExecStart=-/bin/sh kit`, `--entrypoint=sh image kit`
_IS_SHELL = re.compile(rf"(?:\S*[/=])?[^\w./=]*(?:{_SHELLS})(?:\.exe)?|[^\w./=]*(?:source|\.)")
_SHELL_VARIABLE = re.compile(r"\$(?:\{(?:shell|bash)\}|\((?:shell|bash)\)|(?:shell|bash)(?!\w))")
_CLAUSE_ENDS = re.compile(r"[\n;&|]")
# the plain forms in which the name of a shell is only a word: a list of programs to install or to go through, the folder that
# docker builds, and a question where the shell is, whose answer can be the shell of the words behind it. Nothing in front of the
# form reaches past the end of a command as `_behind_a_shell` sees it, so that each command is read once.
_PLAIN_FORM = re.compile(
    r"(?:[\s@$>#%+-]|(?:run|sudo)\s|\w+=(?:[^\s()\[\]{},]*[^\s()\[\]{},:])?\s)*+(?:"
    r"(?:apt|apt-get|apk|dnf|yum|zypper|brew|choco|scoop|winget|conda|mamba|npm|pnpm|yarn|gem|cargo|go|uv(?:\s+tool)?|pipx|"
    r"(?:(?:uv|python[\d.]*\s+-m)\s+)?pip[\d.]*)(?:\s+-[\w=.:/-]+)*\s+(?:install|add|i)|pacman\s+-s\w*"
    r"|docker\s+(?:buildx\s+)?build|for\s+\w+\s+in|(?P<asks>command\s+-v|which|type))\s")
_MARKS_TO_ONE = str.maketrans({'"': "[", "'": "[", "`": "("})
_GLUED = re.compile(r"(?<=[\w/$}.~-])(?:\\*+[\"'])++(?=[\w/${.~-])")  # `b"a"sh`, `"$D"/tool`
_LINE_END = re.compile(r"(?<!\\)\\[nrt]")  # in a string
_LONG_NUMBER = re.compile(r"&#([0-9]{8,})")
_REDIRECTS = re.compile(r"&>>?|[<>]&|>\|")  # signs that end no command: `sh 2>&1 tool`
_NAMED_SHELL = re.compile(rf"(?<![\w.-])(?:{_SHELLS}|source)(?![\w-])|(?<![\w./*?$)\]}}])\.(?=[ \t])|\$\{{?(?:SHELL|BASH)\b",
                          re.I)
_SIGN_OR_MARK = re.compile(r"(?<!\\)(\\*+)([\"'])|[\n;&|]")  # from the first of a row of `\` on
_MARK_OF_STRING = re.compile(r"(?<!\\)(\\*+)([\"'])")
_QUOTED_MAX = 400  # characters between two marks
_GIVEN_PART = 2**16  # characters after which the time is looked at
# `bash -lc "ruff check"`: what stands behind such an option is a command of its own. All of this on the text as written: `-C` is
# another option.
_SHELL_WITH_OPTIONS = re.compile(rf"(?<![\w.-])(?:{_SHELLS})(?:\.exe)?[\"'\\]*(?=[ \t,]+[\"'\\]*[-+])", re.I)
_OPTION = re.compile(r"[ \t,]+[\"'\\]*([-+][\w-]*)[\"'\\]*(?=[\s,]|\Z)")
_HAS_VALUE = re.compile(r"[-+]\w*[oO]|--(?:rcfile|init-file)")
_VALUE = re.compile(r"[ \t,]+[^\s,]+")
_BLANKS = re.compile(r"[ \t,]*")
_COMMAND_OPTION = re.compile(r"-[A-Za-z]{0,30}c[A-Za-z]{0,30}")
_MAY_HOLD_ONE = re.compile(r"-[A-Za-z]{0,30}c")
_MARK = re.compile(r"(?<!\\)(\\*+)([\"'`])")
_REST_OF_WORD = re.compile(r"(?:\\++[^\s\\\"'`]|[^\s\\\"'`;&|()<>,\]}])++")
_MAX_INSIDE = 4  # commands in commands; the words of one further inside all count
# in the sentences of a page: a path right behind a shell and its options
_TOLD = re.compile(rf"(?<![\w.-])(?:{_SHELLS}|source)(?:\.exe)?((?:[ \t]+[-+][\w-]{{1,40}}){{0,8}})[ \t]+"
                   r"(?=([^\s;&|<>()]*/[^\s;&|<>()]*))|(?<![^\s(])\.[ \t]+(?=(\.{1,2}/[^\s;&|<>()]*))", re.I)
_PAGES = (".md", ".txt", ".text", ".html", ".htm", ".xhtml")
_PAGE_NAMES = re.compile(r"(?:readme|licen[cs]e|copying|copyright|notice|changelog|changes|authors|contributors)(?:[-_][\w-]*)?")
_PROMPT = re.compile(r"^[ \t>*+-]{0,20}\$[ \t]+(.+)", re.M)  # `$ sh tool`, a command and no sentence
_CODE_TAG = re.compile(r"<(/?)(?:code|kbd|pre|samp|tt)\b[^<>]{0,200}>", re.I)
# a name of usual letters as it stands at the end of a path, and one that has to be looked for as a whole
_PLAIN_NAME = re.compile(r"(?:[a-z0-9_-]|\.(?=[a-z0-9_]))+")
_LAST_NAME = re.compile(rf"(?<![^{_BETWEEN}/])(?:[a-z0-9_-]|\.(?=[a-z0-9_]))++(?![\w/]|\.\w)")
_ENTRIES = ("index.js", "index.cjs", "index.mjs", "index.ts", "__main__.py", "__init__.py", "setup.py", "package.json",
            "makefile")
_ADDED = (".js", ".cjs", ".mjs", ".ts", ".py", ".sh", ".json")
_PLACE = r"(?:worktrees/[^/]+/)?(?:modules/(?:[^/]+/)*?)?"  # git keeps the same files for a submodule and for a linked work tree
_HOOKS = ("applypatch-msg", "commit-msg", "fsmonitor-watchman", "p4-changelist", "p4-post-changelist", "p4-pre-submit",
          "p4-prepare-changelist", "post-applypatch", "post-checkout", "post-commit", "post-index-change", "post-merge",
          "post-receive", "post-rewrite", "post-update", "pre-applypatch", "pre-auto-gc", "pre-commit", "pre-merge-commit",
          "pre-push", "pre-rebase", "pre-receive", "prepare-commit-msg", "proc-receive", "push-to-checkout",
          "reference-transaction", "sendemail-validate", "update")
_GIT_TOP = re.compile(_PLACE + r"(HEAD|(?:ORIG|FETCH|MERGE|REBASE|CHERRY_PICK|REVERT|BISECT|AUTO_MERGE)_HEAD|"
                      r"(?:COMMIT_EDIT|MERGE_|SQUASH_|TAG_EDIT|NOTES_EDIT)MSG|config|config\.worktree|description|index|"
                      r"packed-refs|shallow|commondir|gitdir|info/(?:exclude|attributes|refs|sparse-checkout|grafts)|refs/.+|logs/.+|"
                      r"rr-cache/[0-9a-f]+/(?:pre|post|this)image(?:\.\d+)?|"
                      r"hooks/(?:" + "|".join(_HOOKS) + r")\.sample|objects/.+)")
_HOOK = re.compile(_PLACE + r"hooks/[^/]+")
_CONFIG = re.compile(_PLACE + r"config(?:\.worktree)?")
_BRANCH = re.compile(_PLACE + r"(?:refs|logs)/.+")
_REFERENCE = re.compile(_PLACE + r"refs/.+")
_DATA = re.compile(_PLACE + r"(?:index|sharedindex\.[0-9a-f]{40,64}|objects/.+)")
_SETTINGS = ("config", "config.worktree")
# a setting whose value git runs, or a file of further settings, as `_runs_command` reads them
# (`partialclonefilter` names the objects that later fetches leave out, and nothing is started with it)
_RUNS_COMMAND = re.compile(rb"(?im)^[ \t]*(?:\[pager[ \t]*\]|fsmonitor[ \t]*=(?![ \t]*(?:true|false|yes|no|on|off|[01])[ \t]*$)"
                           rb"|(?:hookspath|pager|editor|askpass|external|textconv|driver|clean|smudge|process|helper|program|"
                           rb"browser|uploadpack|receivepack|gitproxy|smtpserver|path|vcs|allow|"
                           rb"(?!partialclonefilter[ \t]*=)[\w-]*(?:command|hook|filter|cmd))[ \t]*="
                           rb"|\[url[ \t]+ext::|(?:push)?url[ \t]*=[ \t]*ext::|[\w-]+[ \t]*=[ \t]*!)")
# the name and password in the address of a remote, and the header that a CI job adds
_ACCESS = re.compile(rb"(?i)(?<=://)(?:[\w.~%+=-]{0,200}:[\w.~%+=-]{1,1000}|[\w~%+=-]{1,1000})(?=@)"
                     rb"|(?<=authorization: )(?:basic|bearer) [\w+/=.~-]{1,4000}")
_SAMPLES = re.compile(r"[*?$\[{][^\s/;|&()<>]{0,100}\.sample")
# lines of settings as `git init` and `git clone` write them: neither git nor a shell runs any of them
_WRITTEN = re.compile(rb"""\s*(?:\[(?:core|init|user|remote "[\w./-]+"|branch "[\w./-]+")\]|(?:repositoryformatversion|"""
                      rb"filemode|bare|"
                      rb"logallrefupdates|ignorecase|precomposeunicode|symlinks|autocrlf|defaultbranch|url|fetch|remote|merge|active)"
                      rb" = [\w.:/@+*~-]*)?\s*")
_LOOSE_OBJECT = re.compile(_PLACE + r"objects/[0-9a-f]{2}/(?:[0-9a-f]{38}|[0-9a-f]{62})")
# what git-lfs and git-annex name by the hash of its content, which can be of any kind
_BY_HASH = re.compile(_PLACE + r"(?:lfs/objects/[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]{64}|lfs/(?:tmp|incomplete)/[0-9a-f-]+"
                      r"|annex/objects/.+/[A-Z0-9_]+-s\d+(?:-[\w-]+)?--[0-9a-f]{32,}[^/]*)")
_REF = re.compile(rb"\s*(?:[0-9a-f]{40}|[0-9a-f]{64}|ref: refs/[^\s;|&$`()<>]{1,1024})\s*")
_GITDIR = re.compile(rb"gitdir: [^\r\n;|&$`()<>]*\r?\n?")
# the index, a pack and what belongs to it, each by its first bytes
_PACKED = re.compile(rb"DIRC\x00{3}[\x02-\x04]|PACK\x00{3}[\x02\x03]|\xfftOc\x00{3}\x02|RIDX\x00{3}\x01"
                     rb"|BITM\x00\x01|MTME\x00{3}\x01|(?:MIDX|CGPH)[\x01\x02]{2}")
_OBJECT = re.compile(rb"(?:blob|tree|commit|tag) (\d{1,20})\0")
_PART = 2**20  # bytes of a record that are read at once
# text in a record: at the start of a line, or long and with words, as it hardly comes about by chance in what is packed
_TEXT_IN_RECORD = re.compile(rb"^[\t\x20-\x7e]{4,}(?=\r?$)|^[\t\x20-\x7e]{8,}|([\t\x20-\x7e]{16,})", re.M)
_PARTS_WORDS = re.compile(rb"[ \t${]")
_PACK_LINE = re.compile(rb"(?:P pack-[0-9a-f]{40,64}\.pack|[0-9a-f]{40,64}(?: (?:HEAD|refs/[^\s;|&$`()<>]{1,1024}))?)?")
_LOG = re.compile(rb"(?:[0-9a-f]{40,64} [0-9a-f]{40,64} [^\n]*> -?\d+ [+-]\d{4}(?:\t[^\n]*)?)?")  # a line
# Python 3.14 also writes a link with the letter pi in its name
_PYTHON = re.compile(r"(?:bin|scripts)/(?:python|pypy|graalpy)[\d.]*t?(?:\.exe)?|bin/\U0001d70bthon", re.I)
_SITE = re.compile(r"(?:lib(?:64)?/(?:python|pypy)[\d.]*t?/|lib/)site-packages", re.I)
_START_UP = re.compile(r"(?:sitecustomize|usercustomize)\..+|.+\.pth", re.I)
_WAY_OUT = "remove the file or the folder from the skill, or leave it out with `exclude` in .spellwarden/config.yml"
_GIT_WAY_OUT = ("remove that file if neither git nor you put it there, or leave `.git/**` out with "
                "`exclude` in .spellwarden/config.yml")
_USER_WAY_OUT = "remove that file from the skill"


@dataclass
class Budget:
    entries: int = MAX_ENTRIES
    steps: int = MAX_STEPS


@dataclass(frozen=True)
class Read:
    """`files` by the path a report shows; `folders` counts them by folder."""
    files: dict[str, bytes] = field(default_factory=dict)
    folders: dict[str, int] = field(default_factory=dict)
    errors: tuple[Notice, ...] = ()
    # compiled programs of installed packages that the skill names and gives to no shell
    programs: dict[str, int] = field(default_factory=dict)
    large: dict[str, int] = field(default_factory=dict)  # and files over `_LARGE` of the project's own packages
    ended: bool = False  # a limit, a budget or the time ended the reading: `files` holds what was taken until then

    def notices(self, given: Iterable[Notice]) -> list[Notice]:
        """`given`, the notices on dependency folders, with what was judged and what was not said of each folder."""
        rest, out = {*self.folders, *self.programs, *self.large}, []
        for notice in given:
            if notice.code == "dependency_folder" and notice.path in rest:
                rest.discard(notice.path)
                but = "except for " if self.folders.get(notice.path) else ""
                notice = replace(notice, message=f"{notice.message}; {but}{self._said(notice.path, 'that the skill names')}")
            out.append(notice)
        out.extend(Notice("dependency_folder", folder, self._said(folder, "that the skill names or that do not belong there"))
                   for folder in sorted(rest))
        return out

    def unsaid(self, given: Iterable[Notice]) -> list[Notice]:
        """The errors on folders for which `given`, those of `dependency_folders`, has none: one error for a folder is enough."""
        said = {error.path for error in given}
        return [error for error in self.errors if error.path not in said]

    def _said(self, folder: str, which: str) -> str:
        said = []
        if count := self.folders.get(folder, 0):
            said.append(f"{_count(count, 'file')} {which}: judged by every rule and in no hash, so a lock file does not cover "
                        f"{'it' if count == 1 else 'them'}")
        if count := self.programs.get(folder, 0):
            said.append(f"{_count(count, 'compiled program')} that the skill names: not judged")
        if count := self.large.get(folder, 0):
            said.append(f"{_count(count, 'file')} over {_LARGE // 2**20} MiB that the skill names: not judged")
        return "; ".join(said)


def _count(count: int, what: str) -> str:
    return f"{count:,} {what}{'' if count == 1 else 's'}"


class _Ended(Exception):
    pass


def is_interpreter(inner: str) -> bool:
    """Whether `inner`, a path inside a virtual environment, is its interpreter."""
    return _PYTHON.fullmatch(inner) is not None


def text_of(content: bytes) -> str:
    """The text of a file for a search of names. A shell skips NUL bytes and a mark at the start: both readings are searched."""
    text = content.replace(b"\0", b"").decode("utf-8", "replace")
    if content[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text += "\n" + content.decode("utf-16", "replace")
    return text


def _is_list(path: str, content: bytes) -> bool:
    """Whether the file is a list of npm: by its name, as JSON, and with each path to a package as the key of an entry."""
    if posixpath.basename(path).lower() not in _LISTS or b"$(" in content or b"`" in content:
        return False
    if b"node_modules" in re.sub(rb"\"(?:[^\"\n]*/)?node_modules/[^\"\n]*\": ?\{", b"", content):
        return False
    try:
        return isinstance(json.loads(content), dict)
    except (ValueError, RecursionError):
        return False


def _is_built(path: str, content: bytes) -> bool:
    """Whether the file is a source map or the list of a compiler, which holds the path of every file that was read."""
    ending = next((ending for ending in _BUILT if path.lower().endswith(ending)), None)
    if ending is None or b"node_modules" not in content:
        return False
    try:
        said = json.loads(content)
        return isinstance(said, dict) and any(keys <= said.keys() for keys in _BUILT[ending])
    except (ValueError, RecursionError):
        return False


def _patterns_of(text: str) -> set[str]:
    """The last parts of the paths in the text that hold a pattern, a choice or a variable, with `*` for each of them; one that is
    nothing else stands where a whole folder is meant."""
    found = set()
    for word in _PATTERN_WORD.findall(text):
        some = re.sub(r"\*+", "*", re.sub(r"\$\w+|\$?\{[^{}]{0,200}\}|\[[^\[\]]{0,200}\]|[?$\[\]{}]", "*", word))
        found.update({some, some.rstrip(_ENDS)} - {"*", ""})  # the full stop of a sentence
    return found


def _manifest(content: bytes) -> bytes:
    """A `package.json` without its lists of packages, which start nothing. The whole content when it cannot be read."""
    try:
        said = json.loads(content)
        if not isinstance(said, dict):
            return content
        kept = {key: value for key, value in said.items()
                if key not in _PACKAGES or any(kind in plain(json.dumps(value, ensure_ascii=False)) for kind in NAMES)}
        return json.dumps(kept, indent=0, ensure_ascii=False).encode("utf-8", "surrogatepass")
    except (ValueError, RecursionError):
        return content


def _runs_command(content: bytes) -> bool:
    """Whether settings of git hold a value that git runs. What git never writes, a continued line or a lone CR, is not read here:
    such settings are judged."""
    if re.search(rb"\\\r?\n|\r(?!\n)", content):
        return True
    text = content.removeprefix(b"\xef\xbb\xbf").replace(b"\r", b"").replace(b"]", b"]\n")
    return _RUNS_COMMAND.search(re.sub(rb"[\"\\]", b"", text)) is not None


def _is_settings(inner: str) -> bool:
    return posixpath.basename(inner).lower() in _SETTINGS


def _as_git_writes(inner: str, content: bytes) -> bool:
    """Whether a record of git holds the name of a branch or a commit alone, or settings no line of which can start anything."""
    if _CONFIG.fullmatch(inner):
        return not _runs_command(content) and all(_WRITTEN.fullmatch(line.strip()) for line in content.split(b"\n"))
    return inner.endswith("HEAD") and "/" not in inner and _REF.fullmatch(content) is not None


def plain(text: str) -> str:
    """The text in small letters, as `_flat` makes it."""
    return _flat(text).lower()


def _flat(text: str) -> str:
    """The text without quotation marks, escapes, entities and characters nobody sees, `%20` read, and paths with `/`."""
    text = _QUOTES.sub("", text)
    text = _entities_read(text)
    if "%" in text:
        text = urllib.parse.unquote(text)
    return _SLASHES.sub("/", text.replace("\\", "/"))


def _entities_read(text: str) -> str:
    """The text with its entities as characters. `html.unescape` refuses a number of thousands of digits; one of eight or more,
    the zeros in front not counted, is no character."""
    if "&" not in text:
        return text
    return html.unescape(_LONG_NUMBER.sub(lambda match: "&#" + (match[1].lstrip("0")[:8] or "0"), text))


def _passing(look: Callable[[int], None]) -> Callable[[int], None]:
    """For a loop over a text: called with each place that it comes to, this tells `look` of every `_GIVEN_PART` characters."""
    looked = 0

    def passed(at: int) -> None:
        nonlocal looked
        if at - looked >= _GIVEN_PART:
            look(at - looked)
            looked = at
    return passed


def names_in(text: str) -> set[str]:
    """The names in a lower-case text, each also without the marks around it (`_node_modules_`, `a.sh.`)."""
    words = set(_WORD.findall(text))
    for word in [word for word in words if word[0] in _ENDS or word[-1] in _ENDS]:
        words.update((word.rstrip(_ENDS), word.lstrip(_ENDS), word.strip(_ENDS)))
    words.discard("")
    return words


def _imports(text: str, *, started: bool = False) -> Iterator[tuple[str, Collection[str]]]:
    """The modules that a text in small letters imports or starts by name, each with the names it takes from it: `a.b` and `c` for
    `from a.b import c`. Each part of the text is read once, also behind a bracket that nothing closes. Only those that it has
    `started` by name when it is no text of Python."""
    # `a . b` is `a.b`, but the end of a sentence is no part of a name, and `from .a` is of the script's own package
    text = re.sub(r"(?<=\w)(?<!\bfrom)[ \t\f]*\.[ \t\f]*(?=\w)(?!(?:from|import)\b)", ".", text.replace("\r", "\n"))
    for match in _BY_NAME.finditer(text):
        yield match[1], ()
    if started:
        return
    found = list(_IMPORT.finditer(text))
    several = []
    for match, following in zip(found, [*found[1:], None], strict=False):
        if match[1] and match[2]:
            several.append(match)
            continue
        names = []
        for part in text[match.end():following.start() if following else len(text)].partition("\n")[0].split(","):
            item = _IMPORTED.match(part)
            if item is not None:
                names.append(item[1])
            if item is None or item.end() < len(part):
                break  # the list ends here
        if match[1]:
            yield match[1], names
        else:
            yield from ((name, ()) for name in names)
    if several:  # up to the next closing bracket that stands in no comment
        ends = [match.start() for match in re.finditer(r"#[^\n]*|\)", text) if match[0] == ")"] + [len(text)]
        groups: dict[int, list[re.Match[str]]] = {}
        for match in several:
            groups.setdefault(ends[bisect.bisect_left(ends, match.end())], []).append(match)
        for end, opened in groups.items():
            names = set(_IN_BRACKETS.findall(text[opened[0].end():end]))
            yield from ((match[1], names) for match in opened)


def _path_file(content: bytes) -> tuple[list[str], str]:
    """The path lines of a `.pth` file, and the lines that Python runs. Its releases end a line at different characters and do not
    all skip a mark at the start: both readings count."""
    lines = dict.fromkeys((*content.decode("utf-8-sig", "replace").splitlines(),
                           *re.split(r"[\r\n]", content.decode("utf-8", "replace"))))
    run = [line for line in lines if line.startswith(("import ", "import\t"))]
    # Python passes over a line of blanks alone, whichever blanks they are
    return [line.rstrip() for line in lines if line.strip() and line not in run and not line.startswith("#")], "\n".join(run)


def _is_page(path: str, content: bytes) -> bool:
    """Whether the file is a page or a text, of which only some parts are code. With a first line for a program it is a script."""
    name = posixpath.basename(path).lower()
    return not content.removeprefix(b"\xef\xbb\xbf").startswith(b"#!") and (
        name.endswith(_PAGES) or _PAGE_NAMES.fullmatch(name) is not None or page_blocks.kind_of(name) != ""
        or package.written_as_markdown(name))


def _code_of(path: str, raw: str, look: Callable[[int], None]) -> str:
    """The code of a page as one text: its blocks, the commands in its front matter and its code spans, as the rules read them,
    what stands between the tags of code, and the lines that begin with a prompt. The whole page when the rules do not read it."""
    from spellwarden_scan.rules import context, prose, skill
    name = posixpath.basename(path)
    try:
        page = package.Package.build({name: raw.encode("utf-8", "replace")},
                                     markdown_paths=() if page_blocks.kind_of(name) else (name,))
    except (package.TextLimit, package.ContentLimit):
        return raw
    if not page.text_files:
        return raw
    unit, blocks = page.text_files[0], list(page.code_blocks)
    code = [block.text for block in (*blocks, *context.quoted_blocks(unit, blocks), *skill._indented_blocks(page, name))]
    read, passed = 0, _passing(look)
    for line in unit.lines:
        read += len(line)
        passed(read)
        if "`" in line and _READS_FILE.search(_SHELL_VARIABLE.sub(" sh ", plain(_entities_read(line)))):
            taken = 0
            for start, end, _real in prose.spans(line):
                taken += end - start
                if taken > 8 * len(line):  # many marks can be paired with the same one: the line holds all that they do
                    code.append(line)
                    break
                code.append(line[start:end])
    for written in dict.fromkeys((raw, _entities_read(raw))):
        look(len(raw))
        code.extend(match[1] for match in _PROMPT.finditer(re.sub(r"\\\r?\n", "", written)))
    passed, opened = _passing(look), -1
    for tag in itertools.chain(_CODE_TAG.finditer(raw), [None]):
        if opened >= 0:
            code.append(raw[opened:tag.start() if tag else len(raw)])
        opened = tag.end() if tag and not tag[1] else -1
        passed(tag.end() if tag else 0)
    return "\n\n".join(code)  # two ends of a line, so that a `\` in front of them joins no two


def _given(raw: str, page: str = "", look: Callable[[int], None] = lambda _size: None) -> set[str]:
    """What the shells in a text are given: each a part of a line, of which every word counts. In code that is all that stands
    behind the name of a shell, `source` or `.` in its clause, wherever in the clause it stands, but for a few plain forms. In the
    sentences of a page, whose path is `page`, only a path right behind it is given to it (`Use bash ./kit`).

    `look` is told how many characters are read next."""
    found: set[str] = set()
    if page:
        for written in dict.fromkeys((raw, _entities_read(raw))):  # `&quot;bash&quot; ./kit`
            look(len(raw))
            for match in _TOLD.finditer(_flat(written)):
                if not any(_COMMAND_OPTION.fullmatch(option) for option in (match[1] or "").split()):
                    found.add((match[2] or match[3]).lower())
        look(len(raw))
        raw = _code_of(page, raw, look)
    # entities first, as they can be marks and signs: `&quot;sh&quot; tool`, `sh &gt;&amp;2 tool`
    waiting = [(re.sub(r"\\\r?\n", "", _entities_read(raw)), 0)]
    while waiting:
        text, depth = waiting.pop()
        text = _REDIRECTS.sub(" > ", text)
        if depth < _MAX_INSIDE:
            text, inside = _apart(text, look)
            waiting.extend((command, depth + 1) for command in inside)
        look(len(text))
        readings = []
        for written in dict.fromkeys((text, _joined(text, look))):
            look(len(text))
            readings.append(plain(_GLUED.sub("", written).translate(_MARKS_TO_ONE)))
            if _GLUED.search(written) or _LINE_END.search(written):
                look(len(text))
                readings.append(plain(_LINE_END.sub("\n", written).translate(_MARKS_TO_ONE)))
        for said in readings:
            said = _SHELL_VARIABLE.sub(" sh ", said)
            _in_clauses(said, found, look)
            folded = said
            for _ in range(3 if "$(" in said else 0):  # `sh "$(cd "$(dirname "$0")" && pwd)/tool"`
                folded = _COMMAND.sub("$x", folded)
            if folded != said:
                _in_clauses(folded, found, look)
    return found


def _joined(text: str, look: Callable[[int], None]) -> str:
    """The text without the signs between commands that stand in quotation marks behind a shell: `bash --rcfile 'a;b' tool` is one
    command. A mark that ends the string which the shell itself stands in opens nothing: `run("sh one"); tool("two")`.

    `look` is told how many characters are read, as in `_given`."""
    if "'" not in text and '"' not in text:
        return text
    kept: list[str] = []
    done = read = 0
    passed = _passing(look)
    around: tuple[int, str] | None = None  # the mark that is open at `read`
    for shell in _NAMED_SHELL.finditer(text):
        if shell.start() < read:
            continue
        passed(shell.start())
        if (line := text.rfind("\n", read, shell.start()) + 1) > read:
            read, around = line, None
        for mark in _MARK_OF_STRING.finditer(text, read, shell.start()):
            around = (len(mark[1]), mark[2]) if around is None else None if around == (len(mark[1]), mark[2]) else around
        at = shell.end()
        while (sign := _SIGN_OR_MARK.search(text, at)) is not None and sign[2]:
            at, opening = sign.end(), (len(sign[1]), sign[2])
            passed(at)
            if opening == around:
                around = None
                continue
            for closing in _MARK_OF_STRING.finditer(text, at, at + _QUOTED_MAX):
                slashes, mark = len(closing[1]), closing[2]
                if (slashes, mark) in (opening, around):
                    break
                if around is None and (0, mark) == opening and (mark == "'" or not slashes % 2):
                    break  # a shell knows no `\` between two `'`
            else:
                continue
            if (slashes, mark) == around:
                continue
            inner = text[at:closing.start()]
            if "\n" in inner and (around is not None or text[sign.start() - 1] not in " \t="):
                continue  # rather the end of one string and the start of another
            if _CLAUSE_ENDS.search(inner):
                kept.extend((text[done:at], _CLAUSE_ENDS.sub("_", inner)))
                done = closing.start()
            at = closing.end()
        read = sign.start() if sign else len(text)
    return "".join((*kept, text[done:]))


def _in_clauses(said: str, found: set[str], look: Callable[[int], None]) -> None:
    """Adds what the first shell of each clause is given, to the end of the clause."""
    at = done = 0
    passed = _passing(look)  # a line can be the whole text
    while at < len(said):
        end = said.find("\n", at + _GIVEN_PART)
        end = len(said) if end < 0 else end
        look(end - at)
        for match in _READS_FILE.finditer(said, at, end):
            passed(match.start())
            if match.start() < done:
                continue
            start = max(done, *(said.rfind(mark, done, match.start()) + 1 for mark in "\n;&|"))
            stop = _CLAUSE_ENDS.search(said, match.end(), end)
            done = stop.start() if stop else end
            clause = said[start:done]
            begins = _behind_a_shell(clause, look)
            if begins is not None and (behind := clause[begins:].strip()):
                found.add(behind)
        at = end


def _behind_a_shell(clause: str, look: Callable[[int], None]) -> int | None:
    """Where the words begin that the first shell of a clause is given. In a plain form the first name of a shell is none."""
    command, first, passed = 0, True, None  # where the command begins that is read, whether its first word follows, and its form
    looked = 0
    for match in _WORD_OR_MARK.finditer(clause):
        word = match[0]
        if match.end() - looked >= _GIVEN_PART:
            look(match.end() - looked)
            looked = match.end()
        if word[0] in "()[]{},":
            if passed is not None and passed["asks"] and ("(" in word or ")" in word):  # `$(command -v bash) tool`
                return match.end()
            command, first, passed = match.end(), True, None
            continue
        # `du -sh`: with a `-` only where a command begins, as a rule of make writes it
        if word[-1] in "hel." and (first or word[0] != "-" or "/" in word or "=" in word) and _IS_SHELL.fullmatch(word):
            passed = _PLAIN_FORM.match(clause, command) if passed is None else None
            if passed is None:
                return match.end()
        first = False
        if word[-1] == ":":  # `run: docker build .`
            command, first, passed = match.end(), True, None
    return None


def _apart(raw: str, look: Callable[[int], None]) -> tuple[str, list[str]]:
    """The text without the commands that its shells are given behind `-c`, and these commands. What follows such a command stays
    in its line, since the shell has it as well: `bash -c '. "$0"' tool`."""
    kept: list[str] = []
    inside: list[str] = []
    done, passed = 0, _passing(look)
    seen = bytearray()
    for match in _SHELL_WITH_OPTIONS.finditer(raw) if _MAY_HOLD_ONE.search(raw) else ():
        passed(match.start())
        if match.start() < done:
            continue
        at, command = match.end(), False
        for _ in range(20):
            option = _OPTION.match(raw, at)
            if option is None:
                break
            at = option.end()
            command = command or _COMMAND_OPTION.fullmatch(option[1]) is not None
            if _HAS_VALUE.fullmatch(option[1]) and (value := _VALUE.match(raw, at)):
                at = value.end()
        if not command:
            continue
        at = _BLANKS.match(raw, at).end()
        seen = seen or bytearray(len(raw) + 1)
        end = _word_end(raw, at, look, seen)
        if end > at:
            kept.append(raw[done:at])
            inside.append(raw[at:end])
            done = end
    return "".join((*kept, raw[done:])), inside


def _word_end(raw: str, at: int, look: Callable[[int], None], seen: bytearray) -> int:
    """Where the word of a shell that begins at `at` ends, quotation marks read, also where they stand in a string of another
    language behind a `\\`; `at` when one of them is not closed. `seen` holds the places between marks that the words before it
    came by, one bit for each depth: the next word begins behind one that ended, so a word at such a place is not closed."""
    begin, around, looked = at, 0, at
    while at < len(raw):
        if seen[at] & 1 << around:
            return begin
        seen[at] |= 1 << around
        if (opening := _MARK.match(raw, at)) is not None:
            depth, mark = len(opening[1]), opening[2]
            if depth < around:  # the end of the string that holds the whole command
                break
            around = depth
            if depth > 3:
                return begin
            for closing in _MARK.finditer(raw, opening.end()):
                if closing.end() - looked >= _GIVEN_PART:
                    look(closing.end() - looked)
                    looked = closing.end()
                if closing[2] == mark and (
                        len(closing[1]) <= depth or not depth and (mark == "'" or not len(closing[1]) % 2)):
                    break
            else:
                return begin
            at = closing.end()
        elif (rest := _REST_OF_WORD.match(raw, at)) is not None:
            at = rest.end()
        else:
            break
    return at


def _pattern(written: str) -> str:
    """A path as a text writes it below a folder, with `*` for each part that can be more than one name; "" when it leads out."""
    for _ in range(3):  # a choice in a choice
        written = _CHOICE.sub("*", written)
    said = posixpath.normpath(re.sub(r"\*+", "*", _UNKNOWN.sub("*", written)).rstrip(_MARKS).lstrip("/") or ".")
    return "" if said in (".", "..") or said.startswith("../") else said


def _found_by(words: list[str], kind: str) -> tuple[set[str], set[str]]:
    """Of one `find` with these words: the places in a folder called `kind` where it looks, and the names it asks for. What it
    leaves out, by `-not` or by `-prune`, is neither."""
    pruned, left_out = False, [False] * len(words)
    for at in range(len(words) - 1, -1, -1):
        if words[at] == "-prune":
            behind = [word for word in words[at + 1:at + 4] if word != ")"]
            pruned = not behind or behind[0] in ("-o", "-or")
        elif words[at] in _ACTS:
            pruned = False
        left_out[at] = pruned
    places: set[str] = set()
    names: set[str] = set()
    negated, depth, outside, tests = False, 0, 0, False
    for at, word in enumerate(words):
        if word == "(":
            depth += 1
            outside, negated, tests = outside or (depth if negated else 0), False, True
        elif word == ")":
            outside, depth = 0 if outside == depth else outside, max(depth - 1, 0)
        elif word in ("-not", "!"):
            negated, tests = not negated, True
        elif word.startswith("-") or not tests:
            value = words[at + 1] if word in _TESTS and at + 1 < len(words) else "" if word.startswith("-") else word
            if value and not (negated or outside or left_out[at]):
                if place := _IN_OWN[kind].search(value):
                    places.add(place[1] or "")
                elif word in _TESTS:
                    names.add(value)
            negated, tests = False, tests or word.startswith("-")
    return places, names


def _given_to_a_program(text: str) -> Iterator[str]:
    """The words with a path into `.git` or `__pycache__` that a shell, an interpreter or `for NAME in` is given: those behind it
    in the same command, but for the value of an option that leaves something out. `source` and `.` read the first one alone."""
    folded = text
    for _ in range(3):  # `sh "$(cd "$(dirname "$0")" && pwd)/.git"/*`
        folded = _COMMAND.sub("$x", folded)
    yield from _given_in(text)
    if folded != text:
        yield from _given_in(folded)


def _given_in(text: str) -> Iterator[str]:
    for clause in _CLAUSE.finditer(text):
        if not any(f"{kind}/" in clause[0] for kind in OWN):
            continue
        words = re.split(r"[\s<>]+", clause[0])
        behind, first, looped = False, [True], None  # `first`: whether a command begins at each word
        for at, word in enumerate(words):
            previous = words[at - 1] if at else ""
            if behind or previous == "source" or previous == "." and first[at - 1]:
                if not (len(previous) < 100 and _LEAVES_OUT.fullmatch(previous)
                        or word.startswith("!") or _LEAVES_OUT.fullmatch(word[:100].partition("=")[0])):
                    yield word
            if _PROGRAM.fullmatch(word):
                behind = True
            elif word == "in" and at > 1 and words[at - 2] == "for":  # "look for files in" is no loop
                looped = _DO.match(text, clause.end()) is not None if looped is None else looped
                behind = behind or first[at - 2] or looped
            first.append(first[at] and (word in _LEADS or word.endswith(":") or re.search(r"[a-z]", word) is None
                                        or _ASSIGNED.fullmatch(word) is not None))


def _own_patterns(folder: _Folder, text: _Text, step: Callable[[int], None]) -> dict[str, int]:
    """The patterns of a text that reach into a folder of the kind of `folder`, each with what it names there (`_FOREIGN` to
    `_ALL`). One in which nothing has a name (`.git/*`, `.git/**`) stands where the folder is left out, but for one that a
    program is given."""
    found: dict[str, int] = {}
    seen: set[tuple[str, int]] = set()

    def add(written: str, names: int) -> None:
        if len(found) > _MAX_PATTERNS or (written, names) in seen:
            return
        seen.add((written, names))
        step(1 + len(written) // 8)
        pattern = _pattern(written)
        if pattern and (names == _ALL or _NAMING.search(pattern)):
            if names == _NAMED and not _NAMING.search(posixpath.basename(pattern)):
                names = _FOREIGN
            found[pattern] = max(names, found.get(pattern, _FOREIGN))

    def into(said: str, names: int) -> None:
        for match in _INTO_OWN.finditer(said):
            if match[1] == folder.kind and re.search(r"[*?$\[{]", match[2]):
                add(match[2], names)
                latin = re.match(r"[\x00-\x7f]*", match[2])[0]  # a sentence in Chinese goes on without a space
                if latin != match[2] and re.search(r"[*?$\[{]", latin):
                    add(latin, names)

    for raw in dict.fromkeys((text.raw, re.sub(r"\\[nrt]", "\n", text.raw))):  # the end of a line in a string
        flat = text.flat if raw is text.raw else plain(raw)
        shown = _EMPHASIS.sub(r"\2", flat)
        for said, names in {flat: _FOREIGN, shown: _NAMED}.items():
            into(said, names)
            for line in _FIND_LINE.finditer(said):
                places, asked = _found_by(line[1].split(), folder.kind)
                if len(places) * len(asked) > _MAX_PATTERNS:
                    raise _Ended(_TOO_MANY, folder.shown)
                for place in places:
                    for name in asked:
                        add(f"{place}/*/{name}", names)
        for word in _given_to_a_program(_EMPHASIS.sub(r"\2", plain(_BREAKS.sub(";", raw)))):
            into(word, _ALL)
    if len(found) > _MAX_PATTERNS:
        raise _Ended(_TOO_MANY, folder.shown)
    return found


def _is_object(head: bytes) -> bool:
    """Whether a file begins as an object of git does: packed by zlib, with its kind and its size first."""
    try:
        return head[:1] == b"x" and _OBJECT.match(zlib.decompressobj().decompress(head, 32)) is not None
    except zlib.error:
        return False


def _is_whole_object(parts: Iterable[bytes], look: Callable[[int], None]) -> bool:
    """Whether an object of git unpacks to as many bytes as it says, with nothing behind them."""
    unpack, size, start = zlib.decompressobj(), -1, b""
    left = 0
    try:
        for part in parts:
            if unpack.eof:
                return False
            while part:
                out = unpack.decompress(part, _PART)
                look(len(out))
                part = unpack.unconsumed_tail
                if size < 0:
                    start += out
                    said = _OBJECT.match(start)
                    if said is None:
                        if len(start) > 32:
                            return False
                        continue
                    size = left = int(said[1])
                    out = start[said.end():]
                left -= len(out)
                if left < 0:
                    return False
        return size >= 0 and left == len(unpack.flush()) and unpack.eof and not unpack.unused_data
    except zlib.error:
        return False


def _is_whole_pack(head: bytes, parts: Iterable[bytes]) -> bool:
    """Whether the index of git, a pack or what belongs to one ends with the hash of all that stands before it, and the table at
    the start of the index of a pack counts upwards."""
    if head.startswith(b"\xfftOc"):
        table = [head[at:at + 4] for at in range(8, 8 + 1024, 4)]
        if len(table[-1]) < 4 or table != sorted(table):
            return False
    short, long, end = hashlib.sha1(usedforsecurity=False), hashlib.sha256(), b""
    for part in parts:
        end += part
        for so_far in (short, long):
            so_far.update(end[:-32])
        end = end[-32:]
    if len(end) < 20:
        return False
    short.update(end[:-20])
    # git can be told to leave the hash of its index out
    return end == long.digest() or end[-20:] == short.digest() or head.startswith(b"DIRC") and not any(end[-20:])


def _is_compiled(path: str, head: bytes, parts: Iterable[bytes]) -> bool:
    """Whether a file of `__pycache__` has the header of a compiled file of Python, or begins and ends as a pickle of numba."""
    last = b""
    for part in parts:
        last = part[-1:]
    if re.search(r"\.nb[ic]$", path.lower()):
        return head[:1] == b"\x80" and head[1:2] in (b"\2", b"\3", b"\4", b"\5") and last == b"."
    header = bytecode.read_header(head)
    if header is None or b"\0" not in head[4:]:
        return False
    return bytecode.old_magic(header.magic) or bytecode.release_of(header.magic) is not None and header.flags in (0, 1, 3)


def _is_text(content: bytes) -> bool:
    try:
        return b"\0" not in content and content.decode("utf-8") is not None
    except UnicodeDecodeError:
        return False


class _TooMuchText(Exception):
    pass


def _text_in(parts: Iterable[bytes], found: bytearray) -> Iterator[bytes]:
    """Gives the parts on, and collects the text that stands in them as it is, with the ends of the lines before it. More than
    `FILE_MAX` of it ends the reading."""
    def collect(block: bytes) -> None:
        at = 0
        for match in _TEXT_IN_RECORD.finditer(block):
            if match[1] and not _PARTS_WORDS.search(match[1]):
                continue
            found.extend(b"\n" * block.count(b"\n", at, match.start()) or b" ")
            found.extend(match[0])
            at = match.end()
        found.extend(b"\n" * block.count(b"\n", at))
        if len(found) > FILE_MAX:
            raise _TooMuchText

    rest = b""
    for part in parts:
        rest += part
        if cut := rest.rfind(b"\n") + 1:
            collect(rest[:cut])
            rest = rest[cut:]
        elif len(rest) > _PART:  # a line without an end
            collect(rest)
            rest = rest[-64:]
        yield part
    collect(rest)


def read(skill: str, shown: str, files: Mapping[str, bytes], budget: Budget, *, root: str,
         known: Callable[[str], bool] = lambda _path: False, selected: Callable[[str], bool] = lambda _path: True,
         left_out: Callable[[str], bool] = lambda _folder: False, nested: Callable[[str], bool] = lambda _folder: False,
         deadline: Deadline | None = None, user: bool = False, top: bool = False,
         opened: Callable[[str], bool] = lambda _folder: False, added: Sequence[str] = (),
         added_budget: Budget | None = None) -> Read:
    """What to judge in the closed folders of the skill in the directory `skill`, `shown` as reports name it ("" at the scan
    root). `files` are the skill's own; the other parameters are those of `dependency_folders.read`. `top`: the skill
    is the top of a git work tree, whose packages are the project's own.

    `opened` says of the shown path of a dependency folder that the listing read it. `added` are the shown paths of the files to
    judge with the skill besides those found here: regular files and compiled Python files. What is read for these two is paid
    from `added_budget`, or from `budget` when there is none."""
    reading = _Reading(skill, shown, root, budget, known, selected, left_out, nested, deadline, top, opened)
    ended = False
    errors: list[Notice] = []
    place = shown or "."
    try:
        reading.find(skill, shown)
        texts = reading.run(files) if reading.folders else {}
        reading.budget, reading.further = budget if added_budget is None else added_budget, True
        reading.inside_opened(texts)
        reading.rest(added)
    except _Ended as why:
        ended, where = True, str(why.args[1]) if len(why.args) > 1 else place
        # one problem of a folder is said in full: here the limit, whatever else could not be read
        first = reading.further or opened(where)
        reading.problems.insert(0 if first else len(reading.problems), (where, str(why.args[0])))
    for folder in sorted({folder for folder, _ in reading.problems}):
        said = [text for where, text in reading.problems if where == folder]
        more = f" (and {len(said) - 1:,} more)" if len(said) > 1 else ""
        way_out = _USER_WAY_OUT if user else _GIT_WAY_OUT if posixpath.basename(folder).lower() == ".git" else _WAY_OUT
        errors.append(Notice("unreadable", folder, f"{said[0]}{more}; not all that the skill can run there was read, so the scan "
                                                   f"is incomplete: {way_out}"))
    programs = dict(Counter(folder.shown for path, (folder, _inner) in reading.aside.items()
                            if not reading.opened_above(path)[0]))
    large = dict(Counter(folder.shown for folder, _inner in reading.large.values()))
    return Read(reading.files, reading.counts, tuple(errors), programs, large, ended)


@dataclass
class _Folder:
    place: str
    shown: str
    kind: str


@dataclass(frozen=True)
class _Text:
    """One text of the skill: its names, itself in small letters, and, for a script in a closed folder, where it lies."""
    names: set[str]
    flat: str
    raw: str
    folder: _Folder | None = None
    beside: str = ""
    path: str = ""


class _Reading:
    def __init__(self, skill: str, shown: str, root: str, budget: Budget, known: Callable[[str], bool],
                 selected: Callable[[str], bool], left_out: Callable[[str], bool], nested: Callable[[str], bool],
                 deadline: Deadline | None, top: bool, opened: Callable[[str], bool]) -> None:
        self.skill, self.shown, self.opened = skill, shown, opened
        self.root, self.given_root = distant_links.real(root), os.path.abspath(root)
        self.budget, self.known, self.selected = budget, known, selected
        self.left_out, self.nested, self.deadline, self.top = left_out, nested, deadline, top
        self.folders: list[_Folder] = []
        self.files: dict[str, bytes] = {}
        self.counts: dict[str, int] = {}
        self.aside: dict[str, tuple[_Folder, str]] = {}  # compiled programs that are not judged so far
        self.large: dict[str, tuple[_Folder, str]] = {}  # files over `_LARGE` that are not
        self.tops: dict[str, _Folder] = {}  # see `_within`, which fills both
        self.depths: list[int] = []
        self.places: dict[str, tuple[_Folder, str]] = {}  # directories that path lines lead to, by their real path
        self.asked: list[tuple[str, set[str], set[str]]] | None = None
        self.size = 0
        self.seen: set[str] = set()
        self.problems: list[tuple[str, str]] = []
        self.waiting: list[_Text] = []
        self.lists: dict[str, dict[str, list[tuple[str, bool]]]] = {}
        self.odd: dict[str, list[str]] = {}
        self.all: dict[str, list[str]] = {}
        self.walked: dict[str, list[tuple[str, bool]]] = {}  # see `foreign`, which fills it
        self.open: dict[str, tuple[list[tuple[str, bool]], list[str]]] = {}  # and `open_files`
        self.starting: list[tuple[_Folder, str, str, str | None]] = []  # see `run_at_start`
        self.logs: dict[str, list[str]] = {}  # the logs of branches, which hold what an author wrote
        self.texts: dict[str, bytes | None] = {}  # see `_text_of_record`
        self.compared: dict[tuple[str, str], int] = {}  # the patterns that were compared already
        self.silent: set[str] = set()  # settings of git that are judged and not counted
        self.heads: dict[str, bytes | None] = {}
        self.reals: dict[str, str] = {}
        self.further = False  # past what is read without the setting
        self.any_opened = False  # whether one of `folders` is opened; `followed` then keeps the texts, to ask them once more
        self.followed: list[_Text] = []
        self.later: dict[str, tuple[_Folder, str]] = {}  # see `put_off`
        self.unread: set[str] = set()  # files that were asked for and gave no content
        self.above: dict[str, tuple[str, str]] = {}  # see `opened_above`
        self.apart: dict[str, bool] = {}  # see `_is_apart`

    def _spend(self, entries: int) -> None:
        self.budget.entries -= entries
        if self.budget.entries < 0:
            raise _Ended(f"the skills and the folders that no listing enters hold more than {MAX_ENTRIES:,} files and folders")

    def _step(self, count: int = 1) -> None:
        self.budget.steps -= count
        if self.budget.steps < 0:
            raise _Ended("the texts of the skills name too many files and folders to look for each")
        if not self.budget.steps & 1023:
            self._in_time()

    def _in_time(self) -> None:
        if self.deadline is not None and self.deadline.expired():
            raise _Ended("the scan's time limit was reached")

    def find(self, skill: str, shown: str) -> None:
        """The outermost closed folders. A folder that cannot be listed is the listing's own error. A FILE with such a name is
        listed outside git and judged there; git lists none that is called `.git`, and leaves out what it ignores."""
        loose: list[tuple[str, str]] = []
        for count, (directory, below, names) in enumerate(os.walk(skill, followlinks=False), 1):
            if not count % 256:
                self._in_time()
            relative = os.path.relpath(directory, skill).replace(os.sep, "/")
            prefix = "/".join(part for part in (shown, "" if relative == "." else relative) if part)
            self._spend(len(below))
            loose.extend((os.path.join(directory, name), f"{prefix}/{name}" if prefix else name)
                         for name in names if name.lower() in NAMES)
            kept = []
            for name in sorted(below):
                path, place = f"{prefix}/{name}" if prefix else name, os.path.join(directory, name)
                if self.nested(path) or self.left_out(path):
                    continue
                if name.lower() in NAMES:
                    self.folders.append(_Folder(place, path, name.lower()))
                elif not dependency_folders.is_link(place):
                    kept.append(name)
            below[:] = kept
        for place, path in loose:
            content = None if self.known(path) else self._content(place, path, path)
            if content is not None and not (path.lower().endswith(".git") and _GITDIR.fullmatch(content)):
                self._keep(path, path, content)
        self.any_opened = any(self.opened(folder.shown) for folder in self.folders)

    def run(self, files: Mapping[str, bytes]) -> dict[str, bytes]:
        """Reads the closed folders of the skill. Returns the texts of the skill's own files."""
        for folder in self.folders:
            self.foreign(folder)
        self.run_at_start()
        texts: dict[str, bytes] = {}
        for path, content in files.items():
            self._in_time()
            if _is_list(path, content) or (_is_built(path, content) and not self.named_built(path, files)):
                continue
            texts[path] = _manifest(content) if posixpath.basename(path) == "package.json" else content
            self.read_text(path, texts[path])
        self.follow_all()
        self.in_shells(texts)
        self.put_off()
        return texts

    def put_off(self) -> None:
        """Judges the compiled programs and large files of opened folders that a text names. They come behind all that is judged
        in a folder which was not opened, and name nothing further there either."""
        self.later.update((path, there) for path, there in self.aside.items() if self.opened_above(path)[0])
        for path, (folder, inner) in self.later.items():
            self.aside.pop(path, None)
            self.judge(path, self._at(folder, inner), folder.shown, inner)
        self.later = {}

    def inside_opened(self, texts: Mapping[str, bytes]) -> None:
        """Reads the `.git` and `__pycache__` folders inside opened ones as those in any other folder of the skill: what git and
        Python did not put there, and what a text names. `texts` are the skill's own."""
        found: dict[str, list[_Folder]] = {}
        for folder in [folder for folder in self.folders if self.opened(folder.shown)]:
            for inside in self._own_below(folder):
                found.setdefault(inside.kind, []).append(inside)
        followed, self.followed, before = self.followed, [], len(self.files)
        for folders in found.values():
            self.folders.extend(folders)
            for folder in folders:
                self.foreign(folder)
        for text in followed:
            for folders in found.values():
                if self._says(text, folders[0]):
                    self.into(text, folders)
        self.follow_all()
        if len(self.files) > before:  # a script found here can give a program to a shell
            self.in_shells(texts)
        self.put_off()

    def _own_below(self, folder: _Folder) -> Iterator[_Folder]:
        """The outermost folders of git and Python in a dependency folder, outside the skills nested in it."""
        for directory, below, _names in os.walk(folder.place, followlinks=False):
            self._in_time()
            self._spend(len(below))
            relative = os.path.relpath(directory, folder.place).replace(os.sep, "/")
            prefix = folder.shown if relative == "." else f"{folder.shown}/{relative}"
            kept = []
            for name in sorted(below):
                path, place = f"{prefix}/{name}", os.path.join(directory, name)
                if self.nested(path) or self.left_out(path):
                    continue
                if name.lower() in OWN:
                    yield _Folder(place, path, name.lower())
                elif not dependency_folders.is_link(place):
                    kept.append(name)
            below[:] = kept

    def rest(self, added: Iterable[str]) -> None:
        """Judges the files of the listing that nothing took so far."""
        for path in sorted(set(added)):
            self._spend(1)
            self._in_time()
            if (path in self.files or path in self.unread or self.known(path) or not self.selected(path) or self.left_out(path)
                    or self._is_apart(posixpath.dirname(path))):
                continue
            inner = path[len(self.shown) + 1:] if self.shown else path
            place = os.path.join(self.skill, *inner.split("/"))
            if dependency_folders.inside(distant_links.real(place), self.root):  # the listing judges a link that leaves it
                opened = self.opened_above(path)[0]
                self.judge(path, place, opened or self.shown or ".", path[len(opened) + 1:] if opened else inner, counted=False)

    def judge(self, path: str, place: str, shown: str, inner: str, *, counted: bool = True) -> None:
        """Judges a file, whatever it is, whose text names nothing further."""
        self._in_time()
        content = self._content(place, shown, inner)
        if content is None:
            self.unread.add(path)
        else:
            self._keep(path, shown, content, counted=counted)

    def opened_above(self, path: str) -> tuple[str, str]:
        """The outermost opened folder that holds the file `path`, and the folder of git or Python inside it that does, by the
        paths a report shows; "" for none."""
        directory = posixpath.dirname(path)
        if directory not in self.above:
            opened = own = ""
            at = len(self.shown) + 1 if self.shown else 0
            for part in directory[at:].split("/"):
                end, name = at + len(part), part.lower()
                if name in OWN:
                    own = directory[:end] if opened else ""
                    break
                if not opened and name in NAMES and self.opened(directory[:end]):
                    opened = directory[:end]
                at = end + 1
            self.above[directory] = opened, own
        return self.above[directory]

    def _is_apart(self, directory: str) -> bool:
        """Whether a directory below the skill lies in a skill of its own, or in a folder that the settings leave out."""
        if directory not in self.apart:
            at = directory.find("/", len(self.shown) + 1 if self.shown else 0)
            above = []
            while at >= 0:
                above.append(directory[:at])
                at = directory.find("/", at + 1)
            self.apart[directory] = directory != self.shown and any(
                self.nested(folder) or self.left_out(folder) for folder in (*above, directory))
        return self.apart[directory]

    def follow_all(self) -> None:
        while self.waiting:
            self.follow(self.waiting.pop())

    def named_built(self, path: str, files: Mapping[str, bytes]) -> bool:
        """Whether another file of the skill names this one, by its name or by a pattern, but for the comment at the end of a
        bundle. Of the texts only the words that can name such a file are kept."""
        if self.asked is None:
            self.asked = []
            for at, other in files.items():
                self._in_time()
                if posixpath.basename(at) in _IGNORES:
                    continue
                if at.lower().endswith((*_SCRIPTS, ".css")):
                    other = other[:-_LINE] + _MAP_COMMENT.sub(b"", other[-_LINE:])
                text = plain(text_of(other))
                words = {word for ending in _BUILT for word in re.findall(r"[^\s/]{0,255}" + re.escape(ending), text)}
                self.asked.append((at, words, _patterns_of(text)))
        name = plain(posixpath.basename(path))
        for at, words, patterns in self.asked:
            if at != path:
                self._step(1 + len(words) + len(patterns))
                if any(name in word for word in words) or any(fnmatch.fnmatchcase(name, some) for some in patterns):
                    return True
        return False

    def read_text(self, path: str, content: bytes, folder: _Folder | None = None, beside: str = "") -> None:
        self._in_time()
        raw = text_of(content)
        if path.lower().endswith(_SCRIPTS):
            raw = "\n".join("" if "node_modules/" in line and len(line) <= _LINE and _BUNDLED.fullmatch(line.strip()) else line
                            for line in raw.split("\n"))
        flat = plain(raw)
        if folder is not None or any(kind in flat for kind in NAMES):
            raw = raw.lower()
            names = names_in(flat) | names_in(raw) | names_in(re.sub(r"\\[nrt]", " ", raw) if "\\" in raw else "")
            self.waiting.append(_Text(names, flat, raw, folder, beside, path))
        elif self.places:  # known since `foreign`, which reads no text of the skill's own
            self.imported(path, flat, raw.lower())

    def follow(self, text: _Text) -> None:
        if self.places:
            self.imported(text.path, text.flat, text.raw)
        self.into(text, self.folders)
        if text.folder is not None:
            self.walk(text.folder, text.beside, text)
        if self.any_opened and not self.further:
            self.followed.append(text)

    def into(self, text: _Text, folders: Iterable[_Folder]) -> None:
        """Takes what the text names in these folders."""
        asked: dict[str, dict[str, int]] = {}
        for folder in folders:
            self._in_time()
            if self._says(text, folder):
                if self.further:
                    self._step()
                self.walk(folder, "", text)
                if folder.kind in OWN:
                    if folder.kind not in asked:
                        self._step(1 + len(text.flat) // 50_000)
                        asked[folder.kind] = _own_patterns(folder, text, self._step)
                    self.patterns_into(folder, asked[folder.kind])
                else:
                    self.patterns(folder, text)
                    self.started(folder, text)

    @staticmethod
    def _says(text: _Text, folder: _Folder) -> bool:
        return folder.kind in text.names or f"{folder.kind}." in text.flat  # `python -m venv.kit.setup`

    def walk(self, folder: _Folder, start: str, text: _Text) -> None:
        """Takes the files that the text names, going into the directories that it names, through links as the system does."""
        top = distant_links.real(folder.place)
        if not dependency_folders.inside(top, self.root) and folder.kind in OWN:
            return
        waiting, entered = [start], {distant_links.real(self._at(folder, start))}
        hooks = "hookspath" in text.flat
        while waiting:
            inner = waiting.pop()
            if hooks and (inner != start or not start and self._says(text, folder)):  # a directory that the text names
                self.hooks(folder, inner)
            samples = folder.kind == ".git" and posixpath.basename(inner) == "hooks" and _SAMPLES.search(text.flat) is not None
            names = self.named(folder, inner, text)
            if samples:  # `sh .git/hooks/*.sample`
                names = [entry for entries in self.listed(folder, inner).values() for entry in entries]
            for name, is_folder in names:
                self._step()
                path = f"{inner}/{name}" if inner else name
                if not is_folder:
                    shown = f"{folder.shown}/{path}"
                    new = shown not in self.seen or shown in self.silent and shown != text.path  # no file names itself
                    if new and self.counts_as_named(folder, path, text):
                        self.take(folder, path, text)
                    continue
                real = self._real(folder, path)
                if real in entered or not dependency_folders.inside(real, self.root):
                    continue
                entered.add(real)
                waiting.append(path)
                above = os.path.dirname(real)  # where `..` leads from the target of a link
                while above not in entered and above != top and dependency_folders.inside(above, top):
                    entered.add(above)
                    waiting.append(os.path.relpath(above, top).replace(os.sep, "/"))
                    above = os.path.dirname(above)

    def hooks(self, folder: _Folder, inner: str) -> None:
        """The hooks of git directly in a directory that the settings can lead it to."""
        listed = self.listed(folder, inner)
        for hook in _HOOKS:
            self._step()
            for name, is_folder in listed.get(hook, ()):
                if not is_folder:
                    self.take(folder, f"{inner}/{name}" if inner else name, whole=True)

    def _real(self, folder: _Folder, path: str) -> str:
        key = f"{folder.shown}/{path}"
        if key not in self.reals:
            self.reals[key] = distant_links.real(self._at(folder, path))
        return self.reals[key]

    def named(self, folder: _Folder, inner: str, text: _Text) -> Iterator[tuple[str, bool]]:
        """The entries of the directory `inner` that the text names, each with whether it is a directory."""
        listed = self.listed(folder, inner)
        odd = self.odd[f"{folder.shown}/{inner}"]
        for name in sorted(listed.keys() & text.names):
            yield from listed[name]
        for name in odd:
            self._step(1 + len(text.flat) // 50_000)
            if len(odd) > _MAX_ODD or name in text.flat or name in text.raw:
                yield from listed[name]

    def counts_as_named(self, folder: _Folder, inner: str, text: _Text) -> bool:
        if folder.kind == ".git" and _GIT_TOP.fullmatch(inner):  # a text says `config` or `description` of many things
            if inner.endswith("index") and re.match(rb"DIRC\0\0\0[\2\3\4]", self._head(folder, inner) or b""):
                inside = self._text_of_record(folder, inner)
                if inside is not None and not (inside and self.run_by_name(inner, text)):
                    return False
            # git's own samples give no finding
            if inner.endswith(".sample") and (_SAMPLES.search(text.flat) or self.stands(posixpath.basename(inner), text)):
                return True
            return self.stands(f".git/{inner}", text) or self.stands(f"/{inner}", text) or self.run_by_name(inner, text)
        if folder.kind in OWN or "/" not in inner or self._runs(folder, inner):
            return True
        if self.stands(f"{folder.kind}/{inner}", text) or self.stands(inner, text):
            return True
        return self.run_by_name(inner, text)

    def run_by_name(self, inner: str, text: _Text) -> bool:
        """`cd node_modules/kit && sh setup`: a shell is given the name alone, or behind another path."""
        self._step(1 + len(text.flat) // 50_000)
        started = _GIVEN.pattern + r"(?:[^\s;&|]{0,200}/)?"
        return re.search(started + re.escape(posixpath.basename(inner).lower()) + r"(?![\w-]|\.\w)", text.flat) is not None

    def in_shells(self, texts: Mapping[str, bytes]) -> None:
        """Judges the programs put aside, and those left out for their size, of which a text gives the name to a shell. `texts`,
        the skill's own, and what is judged of its closed folders are asked for that once, and only when there is such a
        program. A page that a shell is given is read as the script that it then is."""
        given: set[str] = set()
        words: set[str] = set()
        pages: dict[str, list[str]] = {}
        done = 0
        while self.aside or self.large:
            fresh: set[str] = set()
            for path, content in (*texts.items(), *itertools.islice(self.files.items(), done, None)):
                text, page = text_of(content), _is_page(path, content)
                fresh |= _given(text, path if page else "", self._look)
                if page:
                    pages.setdefault(plain(posixpath.basename(path)), []).append(text)
            texts, done = {}, len(self.files)
            while fresh:
                given |= fresh
                self._look(sum(map(len, fresh)))
                self._step(len(fresh))
                words.update(match[0] for said in fresh for match in _LAST_NAME.finditer(said))
                fresh = {said for name in self._names_given(words, given, pages) for text in pages.pop(name)
                         for said in _given(text, look=self._look)}
            named: dict[str, list[tuple[_Folder, str]]] = {}
            for folder, inner in (*self.aside.values(), *self.large.values()):
                named.setdefault(plain(posixpath.basename(inner)), []).append((folder, inner))
            started = sorted(self._names_given(words, given, named))
            before = len(self.files)
            for name in started:
                for folder, inner in named[name]:
                    self.take(folder, inner, whole=True)
            self.follow_all()
            if len(self.files) == before:
                return

    def _look(self, size: int) -> None:
        """Before so many characters are read."""
        self._step(1 + size // 10_000)
        self._in_time()

    def _names_given(self, words: Collection[str], given: Collection[str], names: Iterable[str]) -> set[str]:
        """Of `names`, those that a shell is given: each at the end of a path or as a word of its own. `words` are such names in
        `given`; a name with other letters than theirs is looked for in `given` itself."""
        found, odd = set(), []
        for name in names:
            self._step()
            if _PLAIN_NAME.fullmatch(name) is None:
                odd.append(name)
            elif name in words:
                found.add(name)
        said = "\n".join(sorted(given)) if odd else ""
        for name in odd:
            self._look(len(said))
            if re.search(rf"(?<![^{_BETWEEN}/]){re.escape(name)}(?![\w/-]|\.\w)", said):
                found.add(name)
        return found

    def stands(self, path: str, text: _Text) -> bool:
        """Whether the path stands in the text as it is, not as the beginning of a longer one."""
        self._step(1 + len(text.flat) // 50_000)
        path, at = path.lower(), -1
        while (at := text.flat.find(path, at + 1)) >= 0:
            after = text.flat[at + len(path):at + len(path) + 2]
            if not re.match(r"[\w/-]|\.\w", after):
                return True
        return False

    def patterns(self, folder: _Folder, text: _Text) -> None:
        """`node_modules/*/setup.sh`, also with a variable or a choice in place of the star, and `find node_modules -name X`. The
        last part has to name something: `**/node_modules/**` and `node_modules/*` stand where a folder is left out."""
        found: set[str] = set()
        for match in _GLOB.finditer(text.flat):
            if match[1] == folder.kind and re.search(r"[*?$\[{]", match[2]):
                pattern = re.sub(r"\$\{[^}/]*\}|\$\w+|\{[^}/]*\}?|\[[^\]/]*\]?", "*", match[2]).rstrip(".,:!")
                found.add(re.sub(r"\*+", "*", re.sub(r"\*+/", "*", pattern)))
        found.update(f"*{match[2]}" for match in _FIND.finditer(text.flat) if match[1] == folder.kind)
        found = {pattern for pattern in found if (last := posixpath.basename(pattern)).endswith(_SHELL) and last.strip("*?")
                 or re.search(r"\w", last.rpartition(".")[0] or last.strip("*?."))}
        if len(found) > _MAX_PATTERNS:
            raise _Ended(_TOO_MANY, folder.shown)
        if not found:
            return
        asked = [re.compile(fnmatch.translate(pattern.replace("[", "?"))) for pattern in sorted(found)]
        if folder.shown not in self.all:
            self.all[folder.shown] = list(self.below(folder, "", deep=True))
        for count, path in enumerate(self.all[folder.shown]):
            if not count % 256:
                self._in_time()
            self._step(len(asked))
            if any(pattern.fullmatch(path.lower()) for pattern in asked) and self._runs(folder, path):
                self.take(folder, path)

    def patterns_into(self, folder: _Folder, patterns: Mapping[str, int]) -> None:
        """Takes the files of `.git` or `__pycache__` that these patterns name. A star reaches through folders, as `find` does. A
        pattern is compared once, whichever text it stands in."""
        fresh = [(pattern, names) for pattern, names in sorted(patterns.items())
                 if self.compared.get((folder.shown, pattern), -1) < names]
        if not fresh:
            return
        self.compared.update({(folder.shown, pattern): names for pattern, names in fresh})
        self._step(sum(len(pattern) for pattern, _names in fresh))
        asked = [(re.compile(fnmatch.translate(re.sub(r"/(?:\*/)+", "*/", f"/{pattern}"))), posixpath.basename(pattern), names)
                 for pattern, names in fresh]
        files, records = self.open_files(folder)
        for count, (path, own) in enumerate(files):
            if not count % 256:
                self._in_time()
            self._step(len(asked))
            lowered = f"/{path.lower()}"
            if any(pattern.fullmatch(lowered) and self._names(folder, path, own, last, names) for pattern, last, names in asked):
                self.take(folder, path)
        given: set[str] = set()
        for pattern, names in fresh:
            if names == _ALL:
                given.update(self._of_records(records, re.sub(r"/(?:\*/)+", "*/", f"/{pattern}")))
        for path in sorted(given):
            self.take(folder, path, given=True)

    def _of_records(self, records: Sequence[str], pattern: str) -> Iterator[str]:
        """The records that the pattern matches: those that begin as it does up to its first star are compared."""
        self._in_time()
        start = re.match(r"/?([^*?\[]*)", pattern)[1]
        low = bisect.bisect_left(records, start, key=str.lower)
        high = bisect.bisect_left(records, start + "\U0010ffff", key=str.lower)
        self._step(1 + high - low)
        asked = re.compile(fnmatch.translate(pattern))
        yield from (path for path in records[low:high] if asked.fullmatch(f"/{path.lower()}"))

    def _names(self, folder: _Folder, path: str, own: bool, last: str, names: int) -> bool:
        """Whether a pattern that matches the file names it; `last` is the last part of the pattern."""
        if names == _ALL:
            return True
        if own and (names == _FOREIGN or not fnmatch.fnmatchcase(posixpath.basename(path).lower(), last)):
            return False
        return not (folder.kind == ".git" and path.endswith(".lock") and self._is_lock(folder, path))

    def _is_lock(self, folder: _Folder, path: str) -> bool:
        """`index.lock`, which git makes while it writes `index`: `rm .git/*.lock` says no more than that. One that runs or
        unpacks is judged by `foreign`."""
        beside = path.removesuffix(".lock")
        return os.path.isfile(self._at(folder, beside)) and self._of_git(folder, beside)

    def open_files(self, folder: _Folder) -> tuple[list[tuple[str, bool]], list[str]]:
        """The files of `.git` or `__pycache__` that a pattern can name, each with whether git or Python put it there, and apart
        from them, in the order of their paths, what only a program is given: what is kept by the hash of its content, the logs
        of the branches, and what begins as the records of git and Python do."""
        if folder.shown not in self.open:
            files: list[tuple[str, bool]] = []
            records = list(self.logs.get(folder.shown, ()))
            for count, (path, own) in enumerate(self.walked.get(folder.shown, ())):
                if not count % 256:
                    self._in_time()
                if folder.kind == ".git" and _BY_HASH.fullmatch(path) or self._begins_as_record(folder, path):
                    records.append(path)
                else:
                    files.append((path, own and not (folder.kind == ".git" and _DATA.fullmatch(path))))
            self.open[folder.shown] = files, sorted(records, key=str.lower)
        return self.open[folder.shown]

    def _text_of_record(self, folder: _Folder, path: str) -> bytes | None:
        """What a program that is given an object, a pack or the index of git, or a compiled file of Python can read in it: the
        text that stands there as it is. None when all of the file is judged: it is no such file as git or Python writes it, and
        reads as a text or holds none."""
        shown = f"{folder.shown}/{path}"
        if shown not in self.texts:
            self.texts[shown] = self._read_record(folder, path)
        return self.texts[shown]

    def _read_record(self, folder: _Folder, path: str) -> bytes | None:
        head = self._head(folder, path)
        if head is None or folder.kind == ".git" and (_BY_HASH.fullmatch(path) or not _DATA.fullmatch(path)):
            return None  # can hold anything
        if not head:
            return b""
        try:
            return self._read_parts(folder, path, head)
        except _TooMuchText:
            return None  # the file is larger still, which is an error when it is taken

    def _read_parts(self, folder: _Folder, path: str, head: bytes) -> bytes | None:
        found = bytearray()
        parts = _text_in(self._parts(folder, path), found)
        if folder.kind != ".git":
            whole = self._of_python(folder, path) and _is_compiled(path, head, parts)
        elif _PACKED.match(head):
            whole = _is_whole_pack(head, parts)
        elif _is_object(head):
            whole = _is_whole_object(parts, self._look)
        else:
            whole = self._begins_as_record(folder, path)  # the list of the packs, whose lines were all looked at
            found.clear()
        if not whole:
            for _part in parts:
                pass
            content = self._content(self._at(folder, path), folder.shown, path, quiet=True)
            if content is None or _is_text(content):
                return None
        text = bytes(found)
        return text if text.strip() else b"" if whole else None

    def _parts(self, folder: _Folder, path: str) -> Iterator[bytes]:
        """The content of a file inside the scan root, in parts."""
        real = distant_links.real(self._at(folder, path))
        try:
            for part in paths.read_parts(self.root, os.path.relpath(real, self.root).replace(os.sep, "/"), _PART):
                self._step(1 + len(part) // 1_000)
                self._in_time()
                yield part
        except FileNotFoundError:
            return
        except (OSError, paths.UnsafePath) as exc:
            self._unread(folder.shown, path, exc)

    def _begins_as_record(self, folder: _Folder, path: str) -> bool:
        """Whether an object, a pack or the index of git, or a compiled file of Python holds what such a file begins with."""
        if folder.kind == "__pycache__":
            head = self._head(folder, path) or b""
            return self._of_python(folder, path) and (not head or head[2:4] == b"\r\n" or head[:1] == b"\x80")
        head = self._head(folder, path) if _DATA.fullmatch(path) else None
        if head is None:
            return False
        if not head or _PACKED.match(head) or _is_object(head):
            return True
        if not _PACK_LINE.fullmatch(head.partition(b"\n")[0]):
            return False
        content = self._content(self._at(folder, path), folder.shown, path, quiet=True)
        return content is None or all(_PACK_LINE.fullmatch(line) for line in content.split(b"\n"))

    def started(self, folder: _Folder, text: _Text) -> None:
        """`node node_modules/kit`, `python -m venv.kit.setup`: a folder or a program started without its ending."""
        # `require(path.join(__dirname, 'node_modules', 'kit'))`
        joined = re.sub(r" ?[,+] ?", "/", re.sub(r"[ \t]+", " ", text.flat))
        named = {match[2] for said in (text.flat, joined) for match in _STARTED.finditer(said) if match[1] == folder.kind}
        named |= {match[2][1:].replace(".", "/") for match in _MODULE.finditer(text.flat) if match[1] == folder.kind}
        entered = {match[2].rstrip("/.") for match in _ENTERED.finditer(text.flat) if match[1] == folder.kind}
        if entered:  # `cd node_modules/kit && node .`, `... && node setup`
            run = {match[1].rstrip(".") for match in _RUN.finditer(text.flat)}  # "" for `node .`
            if len(entered) * len(run) > _MAX_PATTERNS * 10:
                raise _Ended("a text of the skill starts too many programs in it", folder.shown)
            named |= {posixpath.normpath(f"{place}/{name}") for place in entered for name in run}
        for inner in sorted(named):
            self._step()
            found = self.on_disk(folder, posixpath.normpath(inner.rstrip("./")))
            if found is None:
                candidates = [inner.rstrip("./") + ending for ending in _ADDED]
            elif os.path.isdir(self._at(folder, found)):
                candidates = [f"{found}/{name}" for name in (*_ENTRIES, *self.main_of(folder, found))]
                candidates += [found + ending for ending in _ADDED]
            else:
                continue
            for path in candidates:
                if (there := self.on_disk(folder, posixpath.normpath(path))) and os.path.isfile(self._at(folder, there)):
                    self.take(folder, there)

    def on_disk(self, folder: _Folder, inner: str) -> str | None:
        """The path as it is written on the disk, for one in any letters; None when nothing is there."""
        found, is_folder = "", True
        if inner in ("", ".") or inner.startswith(("..", "/")):
            return None
        for part in inner.split("/"):
            there = self.listed(folder, found).get(part.lower()) if is_folder else None
            if not there:
                return None
            name, is_folder = there[0]
            found = f"{found}/{name}" if found else name
        return found

    def main_of(self, folder: _Folder, inner: str) -> list[str]:
        content = self._content(self._at(folder, f"{inner}/package.json"), folder.shown, f"{inner}/package.json")
        try:
            said = json.loads(content or b"{}")
            main = posixpath.normpath(said["main"]) if isinstance(said.get("main"), str) else ""
        except (ValueError, AttributeError, RecursionError):
            return []
        if not main or main.startswith(("..", "/")):
            return []
        return [main, *(main + ending for ending in _ADDED), f"{main}/index.js"]

    def listed(self, folder: _Folder, inner: str) -> dict[str, list[tuple[str, bool]]]:
        """The entries of the directory `inner` by their name in small letters."""
        key = f"{folder.shown}/{inner}"
        if key not in self.lists:
            self._in_time()
            found: dict[str, list[tuple[str, bool]]] = {}
            try:
                with os.scandir(self._at(folder, inner)) as entries:
                    for entry in entries:
                        self._spend(1)
                        found.setdefault(entry.name.lower(), []).append((entry.name, self._is_folder(entry)))
            except OSError as exc:
                self._unlisted(folder)(exc)
            self.lists[key] = found
            self.odd[key] = sorted(name for name in found if not _USUAL.fullmatch(name))
        return self.lists[key]

    @staticmethod
    def _is_folder(entry: os.DirEntry[str]) -> bool:
        try:
            return entry.is_dir()
        except OSError as exc:
            if exc.errno != errno.ELOOP:  # a link that leads to itself: there is nothing to read
                raise
            return False

    @staticmethod
    def _at(folder: _Folder, inner: str) -> str:
        return os.path.join(folder.place, *inner.split("/")) if inner else folder.place

    def _unlisted(self, folder: _Folder) -> Callable[[OSError], None]:
        def said(exc: OSError) -> None:
            if not isinstance(exc, FileNotFoundError):  # git removes its own files while it works
                self.problems.append((folder.shown, f"a folder in it cannot be listed ({exc.strerror or type(exc).__name__})"))
        return said

    def below(self, folder: _Folder, inner: str, *, deep: bool) -> Iterator[str]:
        """The files of the folder's directory `inner`, by their path in the folder."""
        entered: set[str] = set()
        for directory, below, names in os.walk(self._at(folder, inner), followlinks=deep, onerror=self._unlisted(folder)):
            if deep:  # a link to another closed folder is followed; what lies elsewhere in the skill is judged there
                below[:] = [name for name in below if self._enters(os.path.join(directory, name), entered)]
            relative = os.path.relpath(directory, folder.place).replace(os.sep, "/")
            self._in_time()
            objects = folder.kind == ".git" and re.search(r"(?:^|/)objects/[0-9a-f]{2}$", relative) is not None
            self._spend(sum(len(name) not in (38, 62) for name in names) if objects else len(names) + len(below))
            yield from (name if relative == "." else f"{relative}/{name}" for name in sorted(names))
            if not deep:
                return

    def _enters(self, place: str, entered: set[str]) -> bool:
        if not os.path.islink(place):
            return True
        real = distant_links.real(place)
        if real in entered or not dependency_folders.inside(real, self.root):
            return False
        entered.add(real)
        return any(part.lower() in NAMES for part in os.path.relpath(real, self.root).split(os.sep))

    def foreign(self, folder: _Folder) -> None:
        """What is judged without being named."""
        if not dependency_folders.inside(distant_links.real(folder.place), self.root):
            return  # a link to the `.git` of another checkout, which no copy of the skill brings with it
        walked = self.walked.setdefault(folder.shown, [])
        for path in self.below(folder, "", deep=folder.kind in OWN):
            lowered, own = path.lower(), False
            if folder.kind == ".git":
                own = self._of_git(folder, path)
                if own and _BRANCH.fullmatch(path):  # also of a branch called `config`
                    if not _REFERENCE.fullmatch(path):
                        self.logs.setdefault(folder.shown, []).append(path)
                    continue
                if _is_settings(path):  # also where a file `commondir` or `gitdir` leads
                    self.settings(folder, path)
            elif folder.kind == "__pycache__":
                own = self._of_python(folder, path)
            if folder.kind in OWN:
                walked.append((path, own))
            if own:
                continue
            # what git reads in any letters where the system does; the scan can run on another one
            hook = folder.kind == ".git" and (_HOOK.fullmatch(lowered) or posixpath.basename(lowered) in _HOOKS)
            if hook or self._runs(folder, path):  # git starts a hook without a first line with `sh`
                self.take(folder, path)
        if folder.kind not in OWN:
            self.start_up(folder)

    def settings(self, folder: _Folder, path: str) -> None:
        """Judges settings of git, unless each line is one that `git init` or `git clone` writes. They count for the notice when
        a value is known to be run."""
        by_git = posixpath.basename(path) in _SETTINGS  # in these letters
        content = self._content(self._at(folder, path), folder.shown, path, quiet=by_git)
        if content is None:
            return
        runs = _runs_command(content)
        if runs or not by_git or not _as_git_writes("config", _ACCESS.sub(b"x", content)):
            self.take(folder, path, silent=not runs)

    def _of_python(self, folder: _Folder, path: str) -> bool:
        """Whether Python or numba wrote the file: a compiled file directly in `__pycache__`, by its name, or numba's pickle."""
        if "/" in path:
            return False
        if re.search(r"\.(?:pyc|pyo)(?:\.\d+)?$", path.lower()):
            return True
        return (re.search(r"\.nb[ic]$", path.lower()) is not None
                and (self._head(folder, path) or b"\x80").startswith(b"\x80"))

    def _of_git(self, folder: _Folder, path: str) -> bool:
        """Whether git wrote the file, by its place and, where that is easily said, by its content. A branch called `fix/run.sh`
        has files of that name."""
        if _CONFIG.fullmatch(path) or _BY_HASH.fullmatch(path):
            return True
        own = _GIT_TOP.fullmatch(path)
        if own is None:
            return False
        if own[1].startswith(("refs/", "logs/")):
            content = self._content(self._at(folder, path), folder.shown, path, quiet=True)
            if content is None or own[1].startswith("refs/"):
                return content is None or _REF.fullmatch(content) is not None
            return all(_LOG.fullmatch(line) for line in content.split(b"\n"))
        if own[1] == "HEAD" or own[1].endswith("_HEAD"):
            return not containers.runs_or_unpacks("", self._head(folder, path) or b"")
        if own[1].startswith("objects/"):
            head = None if _LOOSE_OBJECT.fullmatch(path) is None else self._head(folder, path)
            return head is not None and not containers.runs_or_unpacks("", head)
        return own[1].startswith(("rr-cache/", "hooks/")) or not containers.runs_or_unpacks("", self._head(folder, path) or b"")

    def start_up(self, folder: _Folder) -> None:
        """What every start of the Python of a virtual environment runs."""
        seen: set[str] = set()
        for top in ("lib", "lib64", "Lib"):  # `lib64` is often a link to `lib`
            real = distant_links.real(self._at(folder, top))
            if real in seen or not os.path.isdir(real) or not dependency_folders.inside(real, self.root):
                continue
            seen.add(real)
            inner = [f"{top}/{name}/site-packages" for entries in self.listed(folder, top).values() for name, is_folder in entries
                     if is_folder] + [f"{top}/site-packages"]
            for place in inner:
                if _SITE.fullmatch(place) and os.path.isdir(self._at(folder, place)):
                    for entries in self.listed(folder, place).values():
                        for name, is_folder in entries:
                            if is_folder and name.lower() in ("sitecustomize", "usercustomize"):
                                for first in ("__init__.py", "__init__.pyc"):
                                    if os.path.isfile(self._at(folder, f"{place}/{name}/{first}")):
                                        self.take(folder, f"{place}/{name}/{first}")
                                        self.starting.append((folder, place, f"{place}/{name}/{first}", None))
                            if not is_folder and _START_UP.fullmatch(name):
                                if not name.lower().endswith(".pth"):
                                    self.starting.append((folder, place, f"{place}/{name}", None))
                                elif not self.path_file(folder, place, name):
                                    continue
                                self.take(folder, f"{place}/{name}")

    def run_at_start(self) -> None:
        """Judges the modules that the files of `starting` import, in the directory `site` of each and where the path lines lead.
        Each stands there with its folder, that directory, its path, and what Python runs of it, None for all of it."""
        for folder, site, path, text in self.starting:
            if text is None:
                content = self.files.get(f"{folder.shown}/{path}")
                text = None if content is None or path.lower().endswith(".pyc") else text_of(content)
            if text is not None:
                own = posixpath.dirname(path)
                self.modules_of(text.lower(), [(folder, site)], None if own == site else (folder, own))
        self.starting = []

    def path_file(self, folder: _Folder, site: str, name: str) -> bool:
        """Follows the path lines of a `.pth` file in the directory `site`. Returns whether it has a line that Python runs."""
        path = f"{site}/{name}"
        if not self.selected(f"{folder.shown}/{path}") or self.left_out(f"{folder.shown}/{path}"):
            return False
        content = self._content(self._at(folder, path), folder.shown, path)
        lines, runs = ([], "") if content is None else _path_file(content)
        if runs:
            self.starting.append((folder, site, path, runs))
        at = os.path.abspath(self._at(folder, site))  # Python takes `..` from the path as it is written, before any link
        itself = distant_links.real(at)
        for line in dict.fromkeys(lines):
            self._spend(1)
            self._in_time()
            if "\0" not in line:
                self.path_line(at, itself, line)
        return bool(runs)

    def path_line(self, site: str, itself: str, line: str) -> None:
        """Python imports from the directory or the archive that the line leads to. Only what lies in a closed folder of the skill
        is new here, and a line that leads out of the scan root is not followed."""
        for said in dict.fromkeys((line, line.replace("\\", "/"))):
            self._step(1 + said.count("/"))
            place = os.path.normpath(os.path.join(site, said))
            if not any(dependency_folders.inside(place, root) for root in (self.root, self.given_root)):
                continue  # not even looked at: it can be the name of another machine
            if not os.path.exists(place):  # in other letters, which some systems do not tell apart
                there = self._within(place)
                found = None if there is None else self.on_disk(*there) if there[1] else ""
                if there is None or found is None or not os.path.exists(self._at(there[0], found)):
                    continue
                place = self._at(there[0], found)
            self._spend(place.count(os.sep))  # each folder on the way is looked at
            real = distant_links.real(place)
            there = self._within(real)
            if there is None or real == itself or real in self.places:
                continue
            if os.path.isdir(real):
                self.places[real] = there
                for name in ("sitecustomize", "usercustomize"):  # every start of Python imports them
                    folder, inner = there
                    first = [(folder, f"{inner}/{entry}" if inner else entry)
                             for entry, is_folder in self.listed(folder, inner).get(f"{name}.py", ()) if not is_folder]
                    first += [(at, f"{below}/__init__.py") for at, below in self.module([there], name)]
                    self.starting.extend((at, inner, path, None) for at, path in first)
            else:
                self.take(*there, whole=True)

    def _within(self, place: str) -> tuple[_Folder, str] | None:
        """The closed folder inside the scan root that holds `place`, also one written in other letters, and the path in it."""
        if not self.tops:
            for folder in self.folders:
                real = distant_links.real(folder.place)
                if dependency_folders.inside(real, self.root):
                    for top in (real, os.path.abspath(folder.place)):
                        self.tops.setdefault(top, folder)
                        self.tops.setdefault(top.lower(), folder)
            self.depths = sorted({top.count(os.sep) + 1 for top in self.tops})
        parts = place.split(os.sep)
        for depth in self.depths:
            top = os.sep.join(parts[:depth])
            folder = self.tops.get(top) or self.tops.get(top.lower())
            if folder is not None:
                return folder, "/".join(parts[depth:])
        return None

    def imported(self, path: str, flat: str, raw: str) -> None:
        """Judges the modules that a text imports or starts by name, as far as they lie where a path line leads. What such a
        module imports itself is not followed. A text in JavaScript or TypeScript imports no module of Python, but it can start
        one: `python -m kit`."""
        self.modules_of(raw, (), None, flat, started=path.lower().endswith(_SCRIPTS))

    def modules_of(self, raw: str, more: Collection[tuple[_Folder, str]], package: tuple[_Folder, str] | None,
                   flat: str | None = None, *, started: bool = False) -> None:
        """Judges the modules that a text names, in the directories where path lines lead and in `more`. `from .a import b` is of
        the script's own `package`."""
        said = {plain(raw) if flat is None else flat}
        if "\\" in raw:  # a line that goes on in the next one, and the end of a line in a string
            said.add(plain(re.sub(r"\\(?:\r?\n|[rt])", " ", raw.replace("\\n", "\n"))))
        for text in sorted(said):
            self._step(1 + len(text) // 50_000)
            for module, names in _imports(text, started=started):
                places: Collection[tuple[_Folder, str]] = [*more, *self.places.values()]
                if module.startswith("."):
                    places = [package] if package is not None else ()
                parts = [part for part in module.split(".") if part]
                for place in places:
                    there: Collection[tuple[_Folder, str]] = [place]
                    for part in parts:
                        there = self.module(there, part)
                        if not there:
                            break
                    for name in names if there else ():
                        self.module(there, name)

    def module(self, places: Iterable[tuple[_Folder, str]], name: str) -> Collection[tuple[_Folder, str]]:
        """Judges the module `name` in these directories, and gives the directories of that name in which its own modules lie."""
        if not name.isascii():
            name = normal_form("NFKC", name).lower()  # as Python reads a name
        found: dict[str, tuple[_Folder, str]] = {}
        for folder, inner in places:
            self._modules(folder, inner, name)
            for entry, is_folder in self.listed(folder, inner).get(name, ()):
                real = self._real(folder, f"{inner}/{entry}" if inner else entry)
                there = self._within(real) if is_folder and real not in found else None
                if there is not None:
                    found[real] = there
                    self._modules(*there, "__init__")
                    self._modules(*there, "__main__")
        return found.values()

    def _modules(self, folder: _Folder, inner: str, name: str) -> None:
        self._step()
        listed = self.listed(folder, inner)
        for ending in _MODULES:
            for entry, is_folder in listed.get(name + ending, ()):
                if not is_folder:
                    self.take(folder, f"{inner}/{entry}" if inner else entry)

    def _head(self, folder: _Folder, path: str) -> bytes | None:
        """The first bytes of a file inside the scan root; None for anything else."""
        shown = f"{folder.shown}/{path}"
        if shown not in self.heads:
            self.heads[shown] = None
            real = distant_links.real(self._at(folder, path))
            if dependency_folders.inside(real, self.root):
                try:
                    if stat.S_ISREG(os.stat(real).st_mode):
                        relative = os.path.relpath(real, self.root).replace(os.sep, "/")
                        self.heads[shown] = paths.read_prefix(self.root, relative, _HEAD)
                except FileNotFoundError:
                    pass
                except (OSError, paths.UnsafePath) as exc:
                    self._unread(folder.shown, path, exc)
        return self.heads[shown]

    def _runs(self, folder: _Folder, path: str) -> bool:
        if folder.kind not in OWN and path.lower().endswith((".d.ts", ".d.mts", ".d.cts")):  # types, which a program only reads
            return containers.runs_or_unpacks("", self._head(folder, path) or b"")
        return containers.runs_or_unpacks(path, b"") or containers.runs_or_unpacks(path, self._head(folder, path) or b"")

    def _size(self, folder: _Folder, path: str) -> int:
        try:
            return os.stat(self._at(folder, path)).st_size
        except OSError:
            return 0

    def _unread(self, shown: str, inner: str, exc: Exception) -> None:
        why = f"larger than {FILE_MAX // 2**20} MiB" if isinstance(exc, paths.TooLarge) else (
            getattr(exc, "strerror", None) or type(exc).__name__)
        self.problems.append((shown, f"{inner} cannot be read ({why})"))

    def _content(self, place: str, shown: str, inner: str, *, quiet: bool = False) -> bytes | None:
        """The content of a regular file inside the scan root, or None; `quiet` when only git's own files are asked for."""
        real = distant_links.real(place)
        opened, own = self.opened_above(f"{shown}/{inner}")
        if opened and not own and not dependency_folders.inside(real, self.root):
            folder = os.path.join(self.skill, *opened[len(self.shown) + 1 if self.shown else 0:].split("/"))
            if dependency_folders.inside(distant_links.real(os.path.dirname(place)), distant_links.real(folder)):
                return None  # the listing has the link, and judges it
        try:
            if not stat.S_ISREG(os.stat(real).st_mode):
                return None
            if not dependency_folders.inside(real, self.root):
                if not quiet:
                    self.problems.append((shown, f"{inner} leads to a place outside the scanned directory"))
                return None
            return paths.read_contained(self.root, os.path.relpath(real, self.root).replace(os.sep, "/"), max_bytes=FILE_MAX)[0]
        except FileNotFoundError:
            return None
        except (OSError, paths.UnsafePath, paths.TooLarge) as exc:
            self._unread(shown, inner, exc)
            return None

    def take(self, folder: _Folder, inner: str, text: _Text | None = None, *, whole: bool = False, silent: bool = False,
             given: bool = False) -> None:
        """Judges a file. A compiled program of a package is put aside, unless `whole`: then git, Python or a shell reads it,
        whatever it begins with. A `silent` file is not counted, until it is taken for another reason. Of a record of git or
        Python that a program is `given` by a pattern only the text in it is judged."""
        inner = posixpath.normpath(inner)
        path = f"{folder.shown}/{inner}"
        if path in self.silent and not silent:
            self.silent.discard(path)
            self._count(path, folder.shown)
        if path in self.seen and not (whole and (path in self.aside or path in self.large)):
            return
        inside = self._text_of_record(folder, inner) if given else None
        if inside == b"":
            return
        if inside is None:
            self.seen.add(path)
        self.aside.pop(path, None)
        self.large.pop(path, None)
        self._in_time()
        if self.known(path) or not self.selected(path) or self.left_out(path):
            return
        if folder.kind == "__pycache__" and "/" not in inner and inner.lower().endswith(".pyc"):
            return  # read as a compiled file already
        opened = self.opened_above(path)[0]
        if opened and self._is_apart(posixpath.dirname(path)):
            return
        if folder.kind not in OWN:
            if _PYTHON.fullmatch(inner):  # the interpreter of this machine, which a virtual environment links to
                real = distant_links.real(self._at(folder, inner))
                if not dependency_folders.inside(real, self.root):
                    return
            if self.top and self._size(folder, inner) > (FILE_MAX if whole else _LARGE):
                if opened:
                    self.later[path] = (folder, inner)
                else:
                    self.large[path] = (folder, inner)
                return
            head = self._head(folder, inner) or b""
            # a shell runs what follows a first line that holds no NUL byte, whatever its first letters are
            if (not whole and b"\0" in head.partition(b"\n")[0] and (containers.program(head) or head.startswith(b"\0asm"))
                    and not inner.lower().endswith((*_SHELL, *_SCRIPTS, *_INTERPRETED))
                    and not (text is not None and self.run_by_name(inner, text))):
                self.aside[path] = (folder, inner)
                return
        if inside is not None:
            self._keep(path, folder.shown, inside, counted=path not in self.files)
            return
        settings = folder.kind == ".git" and _is_settings(inner)
        git_own = folder.kind == ".git" and (_GIT_TOP.fullmatch(inner) is not None or inner.startswith("hooks/"))
        quiet = git_own or self.top and folder.kind not in OWN  # packages of this machine, which are not the skill's
        content = self._content(self._at(folder, inner), folder.shown, inner, quiet=quiet)
        if content is None:
            self.unread.add(path)
            return
        # the token of this machine is no fault of the skill
        if settings or folder.kind == ".git" and _GIT_TOP.fullmatch(inner) and not inner.endswith(".sample"):
            content = _ACCESS.sub(b"x", content)
            if _as_git_writes(inner, content):
                return
        self._keep(path, folder.shown, content, silent=silent, counted=path not in self.files)
        # what lies in a package names nothing further, but for a shell script, which is often a line that starts the next file;
        # git starts a hook without a first line with `sh`
        lowered = inner.lower()
        if (folder.kind in OWN or "/" not in inner or lowered.endswith(_SHELL) or _SHELL_LINE.match(content)
                or posixpath.basename(lowered) in _HOOKS and not content.startswith(b"#!")):
            self.read_text(path, content, folder, posixpath.dirname(inner))

    def _keep(self, path: str, shown: str, content: bytes, *, silent: bool = False, counted: bool = True) -> None:
        self.size += len(content)
        if len(self.files) >= MAX_FILES or self.size > MAX_BYTES:
            raise _Ended(f"more than {MAX_FILES:,} files or {MAX_BYTES // 2**20} MiB in it would have to be judged",
                         self.opened_above(path)[0] or shown)
        self.files[path] = content
        if silent:
            self.silent.add(path)
        elif counted:
            self._count(path, shown)

    def _count(self, path: str, shown: str) -> None:
        """Counts a judged file for the notice on the folder `shown`. An opened folder has none, but a folder of git or Python in
        it does, for what neither of them put there or a text names."""
        opened, own = self.opened_above(path)
        if opened:
            compiled = path.lower().endswith(".pyc") and posixpath.dirname(path) == own and own.lower().endswith("__pycache__")
            if not own or compiled:
                return
            shown = own
        self.counts[shown] = self.counts.get(shown, 0) + 1


__all__ = ["MAX_BYTES", "MAX_ENTRIES", "MAX_FILES", "NAMES", "OWN", "Budget", "Read", "is_interpreter", "names_in", "plain",
           "read", "text_of"]
