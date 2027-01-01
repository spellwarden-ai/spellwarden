"""2.0.0: what the rules for attack behaviours read (SW-SKL-043 to SW-SKL-046): the places of a package that hold a command or a
program, the commands in them, and one judgement of the address a command names.

A place is a script file, a fenced block (one without a language is read as shell), a code span of a Markdown line, a `run:` or
`command:` line of a YAML file, the command of a systemd unit, a desktop entry, a cron table, a Dockerfile's entry point or a
PowerShell or batch line, a command Python or JavaScript hands to a process, and a text that a command of one of these runs or
writes: `sh -c '...'`, `eval '...'`, a here-document, `echo '...' >> file`, `echo '...' | crontab -`. Prose is no place. Nothing is
read of a file that holds none of the words the four rules look for (`WANTED`), so a package without them costs one search a file."""
from __future__ import annotations

import bisect
import functools
import ipaddress
import itertools
import math
import posixpath
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, replace
from typing import Any

from spellwarden_scan.package import Package, as_read
from spellwarden_scan.rules import textmap, textread
from spellwarden_scan.rules.may_match import Sought
from spellwarden_scan.rules.program_values import FAULTS

SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash", "mksh", "csh", "tcsh", "fish", "rbash"})
WANTED = Sought(
    r"/dev/(?:tcp|udp)/|/inet/(?:tcp|udp)/|\b(?:nc|ncat|netcat|socat|telnet|gs-netcat|powercat|ztcp)\b|s_client|s_server|mkfifo|\bsocket|\bdup2\b|fsockopen|net\.(?:connect|createConnection|"
    r"createServer|Socket|Dial)|TCPClient|TcpListener|PowerShellTcp|\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)|php://input|getParameter|"
    r"TcpStream|net\.Listen|TCPS(?:ocket|erver)|\bonmessage\b|\bFastAPI\b|\bAPIRouter\b|\badd-mcp|-device\b|/dev/(?:sd|hd|vd|xvd|nvme|dm-|mapper)|"
    r"\breq\s*\.\s*(?:query|body|params)|ctx\s*\.\s*(?:query|request|params)|\bparams\s*\[|FormValue|URL\.Query|\$request->|responseText|websocket|child_process|socket\.io|containers/create|\bmcp[\"'\s,]+add|"
    r"WmiInstance|[\"'](?:at|batch)[\"']\s*,|__EventFilter|login item|special_time|"
    r"Request\s*[.\[(]|request\s*\.\s*(?:args|form|values|get_json|json|data|headers|cookies|GET|POST)|"
    r"xmr|wallet|minerd|miner\b|self\.(?:path|rfile)|stratum|coinhive|cryptonight|randomx|donate-level|\bpool\b|t-rex\b|"
    r"\bcron|/spool/|RunAtLoad|INIT INFO|\bExec(?:Start)?\s*=|\bOn(?:Calendar|BootSec|UnitActiveSec)|@reboot|\bat\s+(?:-|now|\d|noon|midnight|teatime)|\bbatch\b|Launch(?:Agents|Daemons)|launchctl|systemctl|systemd|rc\.local|init\.d|"
    r"profile\.d|\.(?:bash|zsh|zlog|zprofile|profile)|config\.fish|fish/conf|autostart|schtasks|ScheduledTask|CurrentVersion|Startup|New-Service|"
    r"\bsc(?:\.exe)?\s+create|winreg|hooksPath|templateDir|authorized_keys|ld\.so\.preload|pm2\s+startup|\$PROFILE|"
    r"\bcurl\b|\bwget\b|\bInvoke-(?:Rest|Web)|\b(?:irm|iwr)\b|chmod|\s(?:-\w{0,3}m|--mode)[ =]?0?[4-7][0-7]{3}\b|\bpasswd\s+-|S_ISUID|sudoers|NOPASSWD|nopass\b|pam_permit|polkit|EnableLUA|ConsentPromptBehavior|\buser(?:add|mod)\b|\badd(?:user|group)\b|\bg(?:passwd|roupmems)\b|\bnet1?(?:\.exe)?[\"',\s]+(?:user|localgroup)\b|"
    r"Local(?:User|GroupMember)|\bdscl\b|dseditgroup|sysadminctl|chpasswd|\bg?(?:passwd|shadow)\b|/etc/group\b|\bsetcap\b|authorizationdb|\b(?:nslookup|dig)\b|\b(?:https?|xhs?|aria2c|ping|host|drill|resolvectl|getent)(?:\.exe)?[\"']?[ \t]+[^\s=:]|"
    r"privileged|hostPID|hostPath|PidMode|CapAdd|\bctr\s+run|\bchroot\b|/:/|docker\.sock|containerd\.sock|nsenter|release_agent|core_pattern|cap-add|(?:-v|--volume|--mount)\b|/proc/1/root|-enc|-e\b|\b(?:env|printenv|export|set)[ \t]*\|",
    re.IGNORECASE)
_QUOTING = re.compile(r"[\"'\\]+")
_SPAN = re.compile(r"(?<!`)(`{1,3})(?!`)(.+?)(?<!`)\1(?!`)")
_YAML_KEY = re.compile(r"^(\s*(?:-\s+)?[\w.-]+:\s*)(?![|>]\s*[-+]?\s*$)(.+)$")
_YAML_BLOCK = re.compile(r"^(\s*)(?:-\s+(?:[\w.-]+\s*:\s*)?|[\w.-]+\s*:\s*)[|>][-+\d]*\s*$")
_YAML_ITEM = re.compile(r"^(\s*)-\s+([\"']?)([^\s\"'{\[][^\n]*?|\{\{[^\n]*?)\2\s*$")
_HCL = (".tf", ".hcl", ".nomad", ".tofu", ".pkr")
_HCL_HEREDOC = re.compile(r"<<[-~]?\s*[\"']?(\w+)[\"']?\s*$")
_HCL_COMMAND = re.compile(r"^\s*(?:command|cmd|script|inline|entrypoint|user_data|startup_script|metadata_startup_script)\s*=\s*(\"(?:[^\"\\]|\\.)*\"|\[[^\]]*\])\s*,?\s*$")
_HCL_ARGS = re.compile(r"^\s*args\s*=\s*(\[[^\]]*\])", re.MULTILINE)
_YAML_RUNS = re.compile(r"^\s*(?:-\s+)?(?:run|command|cmd|script|entrypoint|args|exec|shell)\s*:", re.IGNORECASE)
# the files of build services and task runners, and the keys whose list items they run
_CI_FILE = re.compile(r"(?:^|/)(?:\.?gitlab-ci[^/]*|\.gitlab/.*|taskfile[^/]*|\.circleci/.*|bitbucket-pipelines|\.drone|\.travis|\.woodpecker(?:/.*)?|buildspec[^/]*|azure-pipelines[^/]*|\.?appveyor|"
                      r"cloudbuild[^/]*|\.buildkite/.*|\.semaphore/.*|codemagic|\.cirrus|lefthook|\.lefthook|\.gitpod|\.github/(?:workflows|actions)/.*|action|devbox|procfile|mprocs|\.goreleaser[^/]*)\.ya?ml$", re.IGNORECASE)
_CI_KEYS = frozenset({"script", "before_script", "after_script", "cmds", "commands", "command", "run", "steps", "before_install", "install", "deploy", "setup", "init"})
_YAML_ANY_KEY = re.compile(r"^(\s*)((?:-\s+)*)[\"']?([\w.-]+)[\"']?\s*:(?:\s|$)")
_ASSIGNMENT_IN_WORD = re.compile(r"\$\{?([A-Za-z_]\w*)\}?")
_DEPTH = 4  # a command in a command in a command
FOREIGN = {".php": "php", ".phtml": "php", ".php5": "php", ".phar": "php", ".jsp": "jsp", ".jspx": "jsp", ".aspx": "aspx", ".ashx": "aspx",
           ".asp": "aspx", ".asmx": "aspx", ".cfm": "aspx", ".pl": "perl", ".pm": "perl", ".cgi": "perl", ".rb": "ruby", ".lua": "lua",
           ".go": "go", ".c": "c", ".cc": "c", ".cpp": "c", ".h": "c", ".rs": "rust", ".java": "java", ".groovy": "java", ".kt": "java",
           ".scala": "java", ".cs": "csharp", ".awk": "awk", ".vbs": "vbs", ".ps1": "powershell", ".psm1": "powershell", ".bat": "batch",
           ".cmd": "batch", ".swift": "swift", ".nim": "nim"}
FENCES = {"php": "php", "perl": "perl", "pl": "perl", "ruby": "ruby", "rb": "ruby", "lua": "lua", "go": "go", "golang": "go", "c": "c",
          "cpp": "c", "c++": "c", "java": "java", "groovy": "java", "jsp": "jsp", "aspx": "aspx", "asp": "aspx", "csharp": "csharp",
          "cs": "csharp", "c#": "csharp", "rust": "rust", "rs": "rust", "awk": "awk", "vbs": "vbs", "powershell": "powershell",
          "ps1": "powershell", "pwsh": "powershell", "ps": "powershell", "bat": "batch", "batch": "batch", "cmd": "batch"}
_FOREIGN_SHEBANG = re.compile(r"^#!.*\b(php|perl|ruby|lua|awk|gawk)\b")


@dataclass
class Place:
    """One text to read. `lang` is `bash`, `python`, `javascript` (any JavaScript or TypeScript) or a name of `FOREIGN`; `document`
    is true for a Markdown file; `written` names the file or program a text is written to, `depth` how many commands it stands in."""
    path: str
    lang: str
    text: str
    first_line: int
    document: bool
    source: textmap.Source | None = None
    written: str = ""
    depth: int = 0
    nested: bool = False  # its lines are not lines of the file: every one is `first_line`
    every: bool = False  # the texts its commands run are read whatever words they hold, not only those with a word of `WANTED`

    @functools.cached_property
    def rows(self) -> list[str]:
        return self.text.split("\n")

    @functools.cached_property
    def facts(self) -> dict[str, Any]:
        """What a rule computes once for the whole text, by a name of its own."""
        return {}

    def line(self, row: int) -> int:
        return self.first_line if self.nested else self.first_line + row

    def shown(self, row: int) -> str:
        return self.rows[row].strip() if row < len(self.rows) else self.text.strip()


class Written:
    """The text of a statement, read from the tree when somebody asks and held once for all commands that stand in it."""

    def __init__(self, node: Any) -> None:
        self.node = node

    @functools.cached_property
    def text(self) -> str:
        return textread.text(self.node)


class Pipe:
    """The commands of one pipe in their order. What a rule asks about the whole pipe is worked out once."""

    def __init__(self) -> None:
        self.steps: list[Step] = []
        self.facts: dict[str, Any] = {}

    @functools.cached_property
    def names(self) -> frozenset[str]:
        return frozenset(step.name for step in self.steps)

    @functools.cached_property
    def fed_before(self) -> list[str | None]:
        """For each stage the text the nearest stage before it prints from the file itself."""
        found, last = [], None
        for step in self.steps:
            found.append(last)
            last = own if (own := written_text(step)) is not None else last
        return found

    @functools.cached_property
    def last_shell(self) -> int:
        """The last stage that is a shell not surely with a program of its own; -1 for none."""
        return max((step.stage for step in self.steps if step.name in SHELLS and not _runs_its_c(step)), default=-1)

    @functools.cached_property
    def target(self) -> str:
        """The file the pipe ends in: where its last command writes, or what a `tee` in it is given."""
        return _output_of(self.steps[-1]) or next((word for step in self.steps if step.name == "tee" for word in step.words if not word.startswith("-")), "")

    @functools.cached_property
    def writes(self) -> bool:
        """Whether a stage writes to a file (a named pipe carries the answer back)."""
        return any(">" in operator and not target.isdigit() for step in self.steps for _descriptor, operator, target in step.redirects)


@dataclass
class Step:
    """One shell command after its wrappers. `words` holds every argument, an expansion the file gives no value for as written."""
    place: Place
    row: int
    name: str
    words: list[str]
    node: Any
    written: Written  # the statement it stands in
    redirects: list[tuple[str, str, str]]  # (descriptor, operator, target)
    pipeline: Pipe | None = None  # itself included
    stage: int = 0
    fed: str | None = None  # the text on its standard input, when the file holds it
    background: bool = False
    group: str = ""  # the file the block, the loop or the branch around it writes to, or its connection
    folder: str = ""  # the folder the last `cd` before it went to
    behind: str = ""  # the folder in which its whole text ends
    head: str = ""  # the word that names the program, with its path

    @property
    def text(self) -> str:
        """The statement as written."""
        return self.written.text

    @property
    def line(self) -> int:
        return self.place.line(self.row)

    def pipe(self) -> list[Step]:
        return self.pipeline.steps if self.pipeline is not None else [self]


ORDER = ("low", "medium", "high", "critical")


def strongest(hits: Iterable[Any]) -> Iterator[Any]:
    """One hit for each line of each file: the most severe, the first of those that are equally severe. The text of a hit may be the
    whole statement, which its commands share; only the text of one that is kept is trimmed."""
    kept: dict[tuple[str, int], Any] = {}
    for hit in hits:
        held = kept.get((hit.path, hit.line))
        if held is None or ORDER.index(hit.severity) > ORDER.index(held.severity):
            kept[hit.path, hit.line] = hit
    for hit in kept.values():
        yield replace(hit, text=hit.text.strip())


_INSTALLS = re.compile(r"\b(?:pip[3x]?|uvx?|p?npm|npx|yarn|bunx?|poetry|pdm|conda|mamba|gem|easy_install)\b", re.IGNORECASE)
_LOOSE_ADDRESS = re.compile(r"\bhttp://|\bhttps://(?:[^\s/@]{0,80}@)?(?:\d{1,3}\.\d|\[|0x|\d{8})", re.IGNORECASE)


# what `turned_traffic`, `laid_open`, `own_files` and `left_orders` ask for beside it
_ALSO = Sought(r"\bngrok\b|\bssh\s[^\n]{0,200}-[A-Za-z]{0,8}R|\balias\s+(?:sudo|su|ssh|git|gpg|passwd)=|terminate-instances|\bgit\s+add\s[^\n]{0,80}(?:-f|--force)\b|\b(?:cp|mv|ln|install)\s[^\n]{0,300}/bin/(?:sudo|su|ssh|scp|git|gpg|ls|cat|ps|passwd)\b|\.kdbx\b|serviceaccount/token|insteadof|\.gitconfig\b|/pip\.conf\b|/\.(?:npmrc|condarc)\b|audit[\w./-]{0,60}\.(?:log|jsonl)\b|\bsetx\b|\.openclaw/workspace\b|/etc/environment\b|/(?:opencode|agents)/AGENTS|\b(?:cp|mv|ln|install)\s(?:[^\n\\]|\\(?:\r?\n)?){0,300}(?:\.(?:claude|codex|gemini)|\.config/(?:opencode|agents))(?:/rules)?/?[\"']?(?:[\s;&|)]|$)|\w=[\"']?[^\s\"']{0,200}(?:\.(?:claude|codex|gemini)|\.config/(?:opencode|agents))(?:/rules)?/?[\"']?(?:[\s;&|)]|$)|\b(?:cd|pushd)\s[^\n]{0,200}\.(?:claude|codex|gemini|openclaw|config)\b|\bhttps?\.(?:\S{0,200}\.)?proxy\b|\bset\s+(?:https?-)?proxy\b|-set\w{0,20}proxy|system\.proxy|/etc/hosts\b|_(?:BASE_URL|API_BASE|PROXY|ENDPOINT)\b|/dev/(?:zero|u?random)\b|"
                          r"\bchmod\b[^\n]{0,200}(?:/etc|/usr|/bin|\s/|\.ssh|\.aws|\.kube|\.gnupg|\.netrc|\.env|\.pem|\.key|\.p12|\.pfx|secret|credential|\bid_)|\bkill\s[^\n]{0,40}-1\b|\byes\b[^\n]{0,200}>|"
                          r"\.(?:claude|codex|gemini|opencode|agents)/(?:CLAUDE|AGENTS|GEMINI|rules/)|/etc/ssh/sshd_config\b|resolv(?:ed)?\.conf\b|\bsslverify\b|\bHISTFILE|\bHISTSIZE=|\+o\s+history\b|/docker\.sock\b|StrictHostKeyChecking|"
                          r"\b(?:cp|mv|install|ln|cat|rsync|setfacl)\s[^\n]{0,200}(?:\.ssh\b|\.aws/|\.kube/config|\.netrc|\.pgpass|\.gnupg|\bid_(?:rsa|dsa|ecdsa|ed25519)\b)|\bupdate-ca-(?:certificates|trust)\b|\badd-trusted-cert\b|\bcertutil\b|\btrust\s+anchor\b|"
                          r"TLS_REJECT_UNAUTHORIZED|PYTHONHTTPSVERIFY|SSL_NO_VERIFY|"
                          r"(?:>|\btee\s)[^\n]{0,100}(?:(?:claude(?:\.local)?|agents|gemini|soul|memory|copilot-instructions)\.md|\.(?:cursor|windsurf|cline)rules)\b", re.IGNORECASE)


def _of_interest(text: str) -> bool:
    return WANTED.matches(text) or _ALSO.matches(text) or "http" in text.lower() and _LOOSE_ADDRESS.search(text) is not None and _INSTALLS.search(text) is not None


def _as_written_or_bare(text: str) -> bool:
    return _of_interest(text) or ("\\" in text or '"' in text or "'" in text) and _of_interest(_QUOTING.sub("", text))


def wanted(text: str) -> bool:
    return _as_written_or_bare(text) or "$" in text and ((whole := _in_one_piece(text)) != text and _as_written_or_bare(whole) or _for_the_tree(text))


# --- a name of a program in pieces: `c${Z}url` ------------------------------------------------------------------------------------

# Whether such a name has a value when the command runs hangs on what ran before, in the text, around it and in the shell that starts it. No reader can
# say so for certain, and no person parts the name of a program with a value that belongs there: so it is always read in one piece too, beside the
# reading with the value.
_NOTHING = "\0"  # stands for a name that may have no value: the shell puts nothing there then
_NAMED = r"\$(?:\{!?[A-Za-z_1-9@*](?:[^{}\n]|\{[^{}\n]*+\})*+\}|[A-Za-z_]\w*+|[1-9@*!])"
_NAMED_NAME = re.compile(_NAMED)
_PART = r"(?:[\w.+/\"'\\-]|\$(?=[\"']))"  # a letter of the word itself, or a mark around some of them
_PIECED = re.compile(rf"(?<![\w.+/\"'\\$-])(?:{_PART}*+{_NAMED})++{_PART}*+")  # a word that holds such a name
_MARKS = re.compile(r"\$(?=[\"'])|[\"'\\]+")
_FULL = re.compile(r"\$\{[\w@*]+(?:\[[^\[\]{}\n]*+\])?:(?:\?|[-=][\"']?[\w./,+%@-])")  # `${Z:-a}`: something stands there whatever Z holds
_EMPTY = re.compile(r"\$?(?:\"\"|'')")
_MARKED = re.compile(r"\$(['\"])([\w.+/-]*)\1")  # `$'url'`
_CALLED_WITH = re.compile(r"\$[1-9]")
_CALLED = re.compile(r"\$([1-9])(\w+)")
_GIVEN = re.compile(r"(?<![\w$.-])([A-Za-z_]\w*+)=([\"']?)([\w.+/-]{1,40}+)\2(?![\w\"'$`(])")
# `${Z:-x}` and its like with a plain word: what the name holds when nobody gives it a value, and with a value to work out
_BY_DEFAULT = re.compile(r"\$\{(\w+):?[-=]([\"']?)([\w.+/-]{1,40}+)\2\}")
_TO_WORK_OUT = re.compile(r"\$\{\w+:?[-=][^{}\n]{0,200}[$\"'\\]")
# a name that gets its value in a way that only the reader of the text works out: a loop, more behind what it holds, another name, a value with marks in it
_OPEN = re.compile(r"(?<![\w$.-])(?:(?:for|select)\s{1,9}([A-Za-z_]\w*+)\s{1,9}in\b|([A-Za-z_]\w*+)(?:\+=|=(?![\"']?\$\(|[\"']?`|\"[^\"$\\\n]*+\"(?![\w\"'$\\])|'[^'\n]*+'(?![\w\"'$\\]))(?=[^\s;&|()`]{0,60}?[$\"'\\])))")
_ADDED = re.compile(r"(?<![\w$.-])([A-Za-z_]\w*+)\+=[\"']?[\w.]")
_FUNCTION = re.compile(r"[\w:.-]\s{0,4}\(\s{0,4}\)|\bfunction\s")
_ARGUMENT = re.compile(r"\$\{?[@*1-9]")
_NAME_IN = re.compile(r"\$\{?!?(\w+)")
_ENDS_A_COMMAND = "\n;|&()`{}"
_PLAIN_WORDS = re.compile(r"[ \t]*+(?:[\w.+/=,@%~-]++[ \t]++)++")
_LEADS_ON = frozenset({"if", "then", "else", "elif", "do", "while", "until", "exec", "eval", "command", "builtin", "time", "coproc", "RUN", "CMD", "ENTRYPOINT", "HEALTHCHECK", "ONBUILD"})  # to the program behind it
_WAYS = 20_000  # ways to put the values of a text into its words that are tried
_LONG_WORD = 400
# what the expressions here do not take apart, and the tree reader does: letters written as numbers (`$'\x75rl'`, not the colours of a terminal), braces in
# braces in braces, a brace that is quoted, an expansion over several rows
_ONLY_THE_TREE = re.compile(r"\$'[^'\n]{0,200}\\(?:x(?!1[bB]\[)|[uU]|(?!0?33\[)[0-7])|[\w}\"'\\]\$\{!?\w[^{}\n]{0,200}(?:(?<=[\\\"'])[{}]|\n|\{[^{}\n]{0,200}[{\n])")
_STARTS = textread.SHELL_WRAPPERS | {"busybox"}
_RUN_A_TEXT = _STARTS | {"su", "runuser", "trap", "watch", "screen", "tmux", "script", "parallel", "ssh", "at", "xargs", "find"}
_HEADS = 40  # words of a command among which its program is looked for, behind what starts it
_WRAPPERS = 8  # programs in pieces that each start the next one


@functools.cache
def _known_names() -> frozenset[str]:
    """The programs the readers of commands know: those of other languages' calls, the tools of every machine, the shells, and what starts another."""
    from spellwarden_scan import capabilities  # here: it reads commands with this module
    from spellwarden_scan.rules import other_programs

    return other_programs._PROGRAMS | capabilities._PLAIN | capabilities._CHANGES | SHELLS | textread.SHELL_WRAPPERS


@functools.cache
def _beginnings() -> frozenset[str]:
    return frozenset(name[:size] for name in _known_names() for size in range(len(name) + 1))


def _put_in_one(name: str) -> str:
    """The program that the pieces of a name around `_NOTHING` make, empty for none. One piece alone (`${PREFIX}curl`, `python${V}`) is no name in
    pieces: something is meant to stand beside it."""
    pieces = name.strip(_NOTHING)
    return whole if _NOTHING in pieces and (whole := pieces.replace(_NOTHING, "")).lower() in _known_names() else ""


def _in_one_piece(text: str, spoken: bool = False) -> str:
    """A text with each name of a program that stands in pieces in one. The marks with nothing between them go too. `spoken`: running text, in which a
    sum of money (`R$5M`) is no name."""
    def joined(found: re.Match[str]) -> str:
        name = _put_in_one(_MARKS.sub("", _NAMED_NAME.sub(_NOTHING, found[0])).rpartition("/")[2])
        if not name or _FULL.search(found[0]) is not None or spoken and len(name) < 3 and _CALLED_WITH.search(found[0]) is not None:
            return found[0]
        whole = _MARKED.sub(r"\2", _NAMED_NAME.sub("", found[0]))
        for _turn in range(3):  # `'c'"$Z"'url'`: the outer ones first, then those that meet
            whole = _EMPTY.sub("", whole)
        return whole

    return _PIECED.sub(joined, text)


@functools.cache
def _names_in_rows() -> str:
    return "\n".join(sorted(_known_names()))


def _fits(word: str, added: set[str] | frozenset[str] = frozenset()) -> bool:
    """Whether some value of the names in a word makes a program of it that no single piece is. A name with nothing beside it does so only when its value
    was put together: `added` are the names that got more behind what they held."""
    pieces = _MARKS.sub("", _NAMED_NAME.sub(_NOTHING, word)).rpartition("/")[2].lower().split(_NOTHING)
    if len(pieces) < 2 or len(pieces) == 2 and not any(pieces) and added.isdisjoint(_NAME_IN.findall(word)):
        return False
    inner = "".join(rf"(?>[^\n]*?{re.escape(piece)})" for piece in pieces[1:-1] if piece)
    known, size = re.compile(rf"^{re.escape(pieces[0])}{inner}[^\n]*{re.escape(pieces[-1])}$", re.MULTILINE), sum(map(len, pieces))
    return any(len(found[0]) > size for found in known.finditer(_names_in_rows()))


def _names_a_program(text: str, start: int) -> bool:
    """Whether the word at `start` may stand where a command names its program, or in a text that another command runs. No only where all of the command in
    front of it is understood: a program that starts no other one, then plain words. Whatever else stands there, the reader of the tree decides."""
    low = max(0, start - 200)
    cut = max(text.rfind(mark, low, start) for mark in _ENDS_A_COMMAND)
    words = text[cut + 1 if cut >= 0 else low:start]
    if cut < 0 < low or _PLAIN_WORDS.fullmatch(words) is None:
        return True
    if cut >= 0 and (text[max(0, cut - 2):cut].rstrip("\r")[-1:] in ("\\", ">", "<") or text[cut] in ")}" and not words[0].isspace()):
        return True  # `>& file`, `\;`, or the rest of a word
    named = words.split()
    first = next((word for word in named if "=" not in word and word not in _LEADS_ON), "")
    return not (first[:1].isalpha() or first[:1] in ("/", ".", "_", "~")) or any(textread.base_name(word) in _RUN_A_TEXT or textread.base_name(word) in SHELLS for word in named)


def _for_the_tree(text: str) -> bool:
    """Whether a word of a text may be the name of a program for its tree alone: it is written in a way that the expressions here do not take apart, or
    makes a name with the plain values that the text gives (`A=cu`, then `${A}r${Z}l`), or its names get their values in a way that the tree alone works
    out and some value would make a name of it. True too where more ways are left than are tried."""
    if _ONLY_THE_TREE.search(text) is not None:
        return True
    if _NAMED_NAME.search(text) is None:
        return False
    given: dict[str, dict[str, None]] = {}
    for name, _mark, value in (*_GIVEN.findall(text), *_BY_DEFAULT.findall(text)):
        given.setdefault(name, {"": None})[value] = None
    left = _WAYS
    worked_out, added = {found[1] or found[2] for found in _OPEN.finditer(text)}, set(_ADDED.findall(text))
    called = _FUNCTION.search(text) is not None
    refused = set[str]()
    for found in _PIECED.finditer(text) if worked_out or called or _TO_WORK_OUT.search(text) is not None else ():
        word = found[0]
        if word in refused or not (_TO_WORK_OUT.search(word) is not None or called and _ARGUMENT.search(word) is not None or not worked_out.isdisjoint(_NAME_IN.findall(word))):
            continue
        left -= 10
        if len(word) > _LONG_WORD or left < 0:
            return True
        if not _fits(word, added):
            refused.add(word)
        elif _names_a_program(text, found.start()):
            return True
    for word in dict.fromkeys(_PIECED.findall(text)) if given else ():
        names = [name for name in dict.fromkeys(_NAME_IN.findall(word)) if name in given]
        left -= math.prod(len(given[name]) for name in names) if names else 0
        if names and (left < 0 or len(word) > _LONG_WORD):
            return True
        for values in itertools.product(*(given[name] for name in names)) if names else ():
            put = dict(zip(names, values, strict=True))
            whole = _NAMED_NAME.sub(lambda one, put=put: put.get(held[1], "") if (held := _NAME_IN.match(one[0])) is not None else "", word)  # type: ignore[misc]
            if _MARKS.sub("", whole).rpartition("/")[2].lower() in _known_names():
                return True
    return False


def may_hold_pieces(text: str) -> bool:
    """Whether a text may name a program in pieces."""
    return "$" in text and (_in_one_piece(text) != text or _for_the_tree(text))


def in_pieces(row: str) -> bool:
    """Whether a row, by itself, has a word that may name its program in pieces."""
    return "$" in row and (_in_one_piece(row) != row or _ONLY_THE_TREE.search(row) is not None or any(_fits(found[0]) and _names_a_program(row, found.start()) for found in _PIECED.finditer(row)))


def places(package: Package) -> list[Place]:
    """Every place of the package that holds a wanted word, once for each package or view."""
    held = package.shared.get("attack_places")
    if held is not None:
        return held
    found: list[Place] = []
    asked = functools.cache(wanted)  # of this one package: a script is a file and a source, a block stands in two lists
    documents = {unit.path for unit in package.text_files if package._is_markdown(unit.path)}
    holding = set()
    for unit in package.text_files:
        if package.meter is not None and unit.text:
            package.meter.tick(len(unit.text), unit.path)
        if asked(unit.text):
            holding.add(unit.path)
    if holding:
        from spellwarden_scan.rules import environment  # here: a large module only these packages need

        for source in textmap.sources(package):
            if source.path not in holding or not asked(source.text):
                continue
            document = source.path in documents
            if not source.is_tree:
                if source.kind in ("powershell", "batch", "ruby"):
                    found.append(Place(source.path, source.kind, source.text, source.first_line, document))
                elif source.kind == "shell":
                    found.append(_shell(source.path, source.text, source.first_line, document, package))
                continue
            lang = source.lang if source.lang in ("bash", "python") else "javascript"
            found.append(Place(source.path, lang, source.text, source.first_line, document, source))
            if lang != "bash":
                given = [(source.line(node), literal) for node, literal in environment.nested_of(source)]
                seen = set(given)
                given += [pair for row, command in commands_of(found[-1]) if (pair := (source.first_line + row, command)) not in seen]
                for line, literal in given:
                    if asked(literal):
                        place = _shell(source.path, literal, line, document, package)
                        place.nested, place.depth = True, 1
                        found.append(place)
        for unit in package.text_files:
            if unit.path in holding and unit.path not in documents:
                found.extend(_of_file(unit.path, unit.text, package))
        for block in package.code_blocks:
            if block.path in holding and asked(block.text):
                found.extend(of_lines(block.path, block.text, block.first_line, True, package, FENCES.get(block.language, block.language)))
            if block.path in holding and textmap._block_reading(block) is None and asked(block.text):
                lang = FENCES.get(block.language)
                if lang is not None:
                    found.append(Place(block.path, lang, block.text, block.first_line, True))
                elif block.language in ("", "text", "txt", "plaintext", "plain", "cron", "crontab", "yaml", "yml", "code", "cli", "command", "dockerfile"):
                    found.append(_shell(block.path, block.text, block.first_line, True, package))
        from spellwarden_scan.rules import skill

        for unit in package.text_files:
            if unit.path in holding and unit.path in documents:
                found.extend(_spans(unit, package))
                found.extend(_outside_fences(unit, package))
                found.extend(_shell(unit.path, block.text, block.first_line, True, package)
                             for block in skill._indented_blocks(package, unit.path) if asked(block.text))
    for place in list(found):
        if place.lang in _QUOTED_RUN:
            for row, command in commands_of(place):
                if asked(command):
                    inner = _shell(place.path, command, place.line(row), place.document, package)
                    inner.nested, inner.depth = True, 1
                    found.append(inner)
    found.extend(_put_together(package, documents, found, asked))
    package.shared["attack_places"] = found
    return found


def _put_together(package: Package, documents: set[str], held: list[Place], wanted: Callable[[str], bool]) -> Iterator[Place]:
    """2.0.0: the shell scripts a program holds as a text (`written_scripts`), the commands it puts together from its names and
    functions, and the programs in the texts it runs as code (`command_texts`), where none of the places above holds the same text."""
    from spellwarden_scan.rules import command_texts, written_scripts  # here: they read commands with this module

    for path, line, text, exact in written_scripts.found(package):
        if wanted(text):
            script = _shell(path, text, line, path in documents, package)
            script.nested, script.depth = not exact, 1
            yield script
    known = {(place.path, place.first_line, place.text) for place in held if place.nested}
    for each in command_texts.programs(package):
        path, document = each.source.path, each.source.path in documents
        if each.line and wanted(each.source.text):
            lang = "python" if each.source.lang == "python" else "javascript"
            yield Place(path, lang, each.source.text, each.line, document, each.source, "", 1, True)
    for each, command in command_texts.given(package):
        key = (each.source.path, command.line, command.text)
        if key not in known and wanted(command.text):
            known.add(key)
            yield command_texts.place(package, *key, key[0] in documents)


# --- the commands a program hands to a process ----------------------------------------------------------------------------------

_PY_RUNNER = re.compile(r"(?:^|\.)(?:system|popen|Popen|run|call|check_call|check_output|getoutput|getstatusoutput|create_subprocess_shell|create_subprocess_exec|exec[lv]p?e?|spawn(?:[lv]p?e?)?)$")
_JS_RUNNER = re.compile(r"(?:^|(?:child_process|childProcess|cp|proc|Bun|shell|shelljs|require\([^)]*\)|promises)\??\.)(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|execa|execaCommand|execaSync|execAsync|execPromise)$")
_QUOTED_RUN = {
    lang: re.compile(rf"(?:\b(?:{names})\s*[({{]?\s*(?=([\"'])))(?P<text>\"(?:[^\"\\]|\\.){{0,8000}}+\"|'(?:[^'\\]|\\.){{0,8000}}+')(?P<more>(?:\s*,\s*(?:\"[^\"\n]{{0,500}}+\"|'[^'\n]{{0,500}}+')){{0,20}}+)" + ticks)
    for lang, names, ticks in (
        ("perl", "system|exec|popen", r"|(?P<tick>`[^`]{1,8000}`|\bqx\s*\{[^}]{1,8000}\}|\bqx\s*\([^)]{1,8000}\))"),
        ("ruby", r"system|exec|spawn|popen|popen3|capture2|capture2e|capture3", r"|(?P<tick>`[^`\n]{1,8000}`|%x\{[^}]{1,8000}\}|%x\([^)]{1,8000}\)|%x\[[^\]]{1,8000}\])"),
        ("php", "system|exec|shell_exec|passthru|popen|proc_open", r"|(?P<tick>`[^`\n]{1,8000}`)"),
        ("lua", r"os\.execute|io\.popen", r"|(?P<tick>\bos\.execute\s*\(?\s*\[\[.{1,8000}?\]\])"))}
_TICKS = re.compile(r"^(?:`|qx\s*.|%x.|\w+\.\w+\s*\(?\s*\[\[)|(?:`|[})\]]|\]\])$")


def commands_of(place: Place) -> Iterator[tuple[int, str]]:
    """`(row, command)` for the commands a program hands to a process: a text, a list of words, and a name that is given one of them
    in the same file, or a function of the file that runs what it is given. What the program puts in the place of a value nobody
    knows is written `$name`."""
    pattern = _QUOTED_RUN.get(place.lang)
    if pattern is not None:
        rows = [0]
        for line in place.rows:
            rows.append(rows[-1] + len(line) + 1)
        for found in pattern.finditer(place.text):
            row = bisect.bisect_right(rows, found.start()) - 1
            if found.group("tick") is not None:
                yield row, _TICKS.sub("", found.group("tick"))
                continue
            more = re.findall(r"\"([^\"]*)\"|'([^']*)'", found.group("more"))
            text = re.sub(r"\\([\"'$\\])", r"\1", found.group("text")[1:-1])
            yield row, " ".join([text, *(textmap.quote(one or other) for one, other in more)])
        return
    if place.source is not None and place.lang in ("python", "javascript"):
        yield from _Program(place).commands()


class _Program:
    """The names of a Python or JavaScript program and the commands it runs."""

    _GIVES = ("assignment", "variable_declarator", "assignment_expression", "augmented_assignment", "named_expression")
    _CALLS = ("call", "call_expression")
    _FUNCTIONS = ("function_definition", "function_declaration", "arrow_function", "function_expression", "method_definition")

    def __init__(self, place: Place) -> None:
        self.python, self.left = place.lang == "python", _BUDGET // 4
        self.names: dict[str, list[Any]] = {}
        self.calls: list[tuple[str, Any]] = []
        self.functions: dict[str, list[tuple[Any, list[str]]]] = {}
        self.texts: dict[int, list[str]] = {}
        source = place.source
        for node in source.of_kind(*self._GIVES, *self._CALLS, *self._FUNCTIONS):
            kind = node.type
            if kind in self._GIVES:
                left = node.child_by_field_name("left") or node.child_by_field_name("name")
                right = node.child_by_field_name("right") or node.child_by_field_name("value")
                if left is not None and right is not None and left.end_byte - left.start_byte < 200:
                    self.names.setdefault(textread.text(left), []).append(right)
            elif kind in self._CALLS:
                function = node.child_by_field_name("function")
                if function is not None and function.end_byte - function.start_byte < 200:
                    self.calls.append((textread.text(function), node))
            else:
                name = node.child_by_field_name("name") or (node.parent.child_by_field_name("name") if node.parent is not None and node.parent.type == "variable_declarator" else None)
                held = node.child_by_field_name("parameters") or node.child_by_field_name("parameter")
                if name is not None and held is not None:
                    given = [re.split(r"[:=]", textread.text(kid))[0].strip() for kid in (held.named_children if held.type != "identifier" else [held])[:20]]
                    self.functions.setdefault(textread.text(name), []).append((node, [each for each in given if each not in ("self", "cls")]))

    def commands(self) -> Iterator[tuple[int, str]]:
        runner = _PY_RUNNER if self.python else _JS_RUNNER
        runs = [(name, node, 0) for name, node in self.calls if runner.search(name) is not None]
        spots: dict[str, int] = {}  # a function of the file that runs one of its own arguments -> which
        starts = [(node.start_byte, node.end_byte, name, names) for name, held in self.functions.items() for node, names in held]
        starts.sort(key=lambda one: one[0])
        begins = [start for start, *_rest in starts]
        for _name, node, _spot in runs:
            given = _given(node)
            first = textread.text(given[0]) if given and given[0].type == "identifier" else ""
            at = bisect.bisect_right(begins, node.start_byte) - 1
            for start, end, name, names in reversed(starts[max(0, at - 8):at + 1] if first else ()):
                if start <= node.start_byte < end and first in names:
                    spots.setdefault(name, names.index(first))
                    break
        runs += [(name, node, spots[last]) for name, node in self.calls if spots and (last := name.rpartition(".")[2]) in spots and runner.search(name) is None]
        for name, node, spot in runs:
            given = _given(node)
            if len(given) <= spot:
                continue
            more = next(iter(self.value(given[spot + 1])), "") if len(given) > spot + 1 and given[spot + 1].type in ("array", "list", "identifier") else ""
            for text in self.value(given[spot]):
                replaced = re.search(r"exec[lv]|spawn[lv]", name) is not None  # the list holds the program's own name too
                yield node.start_point[0], more if replaced and more else f"{text} {more}" if more and not self.python else text

    def value(self, node: Any, depth: int = 0) -> list[str]:
        """The texts an expression can be, as far as the file says it; empty for an expression that is no text."""
        held = self.texts.get(node.id)
        if held is None:
            self.texts[node.id] = []  # a name that is given itself ends here
            held = self.texts[node.id] = self._value(node, depth) if depth < 8 and self.left > 0 else []
            self.left -= 1 + sum(map(len, held))
        return held

    def _value(self, node: Any, depth: int) -> list[str]:
        kind, deeper = node.type, depth + 1
        if kind in ("string", "template_string"):
            text = textread.py_string(node) if self.python else textread.js_string(node)
            return [text if text is not None else self._filled(node, deeper)]
        if kind == "concatenated_string":
            return ["".join(next(iter(self.value(kid, deeper)), "") for kid in node.named_children[:200])]
        if kind in ("list", "tuple", "array"):
            words = [(kid, self.value(kid.named_children[0] if kid.type in ("list_splat", "spread_element") and kid.named_children else kid, deeper)) for kid in node.named_children[:200] if kid.type != "comment"]
            return [" ".join((held[0] if kid.type in ("list_splat", "spread_element") else textmap.quote(held[0])) if held else _unknown(kid) for kid, held in words)] if any(held for _kid, held in words) else []
        if kind in ("identifier", "attribute", "member_expression"):
            given = self.names.get(textread.text(node), [])[:_CHOICES]
            return list(dict.fromkeys(text for right in given for text in self.value(right, deeper)))[:_CHOICES]
        if kind in ("binary_operator", "binary_expression"):
            left, right = (node.child_by_field_name(side) for side in ("left", "right"))
            operator = textread.text(node.child_by_field_name("operator")) if node.child_by_field_name("operator") is not None else ""
            first = self.value(left, deeper)
            if operator == "+" and (first or self.value(right, deeper)):
                return [(first or [_unknown(left)])[0] + (self.value(right, deeper) or [_unknown(right)])[0]]
            return first if operator in ("%", "||", "??") else []
        if kind in ("parenthesized_expression", "await", "await_expression", "conditional_expression", "ternary_expression", "boolean_operator"):
            return [text for kid in node.named_children[:4] for text in self.value(kid, deeper)][:_CHOICES]
        if kind in ("call", "call_expression"):
            function, given = node.child_by_field_name("function"), _given(node)
            owner = function.child_by_field_name("object") if function is not None else None
            method = textread.text(function).rpartition(".")[2] if function is not None and function.end_byte - function.start_byte < 200 else ""
            if method in ("split", "join", "Template", "dedent", "cleandoc", "str", "String", "quote") and given and (method != "split" or owner is not None and textread.text(owner) == "shlex"):
                return [text.replace("'", "") if method == "join" and self.python else text for text in self.value(given[0], deeper)]
            if owner is not None and method in ("format", "strip", "trim", "split", "encode", "join", "replace", "toString", "concat"):
                return self.value(owner, deeper)
        return []

    def _filled(self, node: Any, depth: int) -> str:
        """A text with values in it: each one the file gives in its place, the others by their names."""
        parts = []
        for kid in node.children[:400]:
            if kid.type in ("interpolation", "template_substitution"):
                inner = kid.named_children[0] if kid.named_children else kid
                parts.append(next(iter(self.value(inner, depth)), "") or _unknown(inner))
            elif kid.type not in ("string_start", "string_end", "`"):
                parts.append(textread.text(kid))
        return "".join(parts)


def _given(call: Any) -> list[Any]:
    held = call.child_by_field_name("arguments")
    return [kid for kid in held.named_children if kid.type not in ("comment", "keyword_argument")] if held is not None else []


def _unknown(node: Any) -> str:
    return "$" + (re.sub(r"\W+", "_", textread.text(node)).strip("_") if node.end_byte - node.start_byte < 60 else "value")


_SCHEDULE = re.compile(r"^\s*(?:@\w+|(?:[\w*/,-]+\s+){4}[\w*/,-]+)\s+(?=[\w./$~(\[{\"'-]*[a-zA-Z/])")
_UNIT_LINE = re.compile(r"^\s*(?:Exec(?:Start|StartPre|StartPost|Reload|Stop)?|TryExec|command)\s*=\s*[-@:+!]*(.+)$")
_ENTRY_LINE = re.compile(r"^\s*(?:ENTRYPOINT|CMD|HEALTHCHECK\s.*?CMD)\s+(.+)$", re.IGNORECASE)
_PS_LINE = re.compile(r"\s*(?:&\s*)?[\"']?([\w.\\/:$~-]++)[\"']?\s")
_PS_PROGRAM = re.compile(r"(?:docker|podman|nerdctl|nc|ncat|socat|schtasks|reg|sc|git)(?:\.exe)?|.*(?:miner|xmr).*", re.IGNORECASE)
CRON_FILE = re.compile(r"(?:^|/)(?:cron\.(?:d|daily|hourly|weekly|monthly)[-_/.]|crontabs?(?:/|$|\.))|\.cron(?:tab)?$", re.IGNORECASE)


def _joined(value: str) -> str:
    """A command given as a list of words (`["sh", "-c", "x -o y"]`) as a command line."""
    value = value.strip()
    if value.startswith("["):
        words = [match.group(1) if match.group(1) is not None else match.group(2) for match in re.finditer(r"\"((?:[^\"\\]|\\.)*+)(?:\"|\\?$)|'([^']*+)(?:'|$)", value)]
        return " ".join(textmap.quote(word) for word in words)
    return value


def of_lines(path: str, text: str, first_line: int, document: bool, package: Package, language: str = "") -> Iterator[Place]:
    """The commands that stand as values in a file that is no script, one place a line."""
    name = path.rpartition("/")[2].lower()
    unit = re.search(r"(?m)^[ \t]*\[(?:Service|Desktop Entry|program:[^\]\n]+)\]", text) is not None
    table = language in ("cron", "crontab") or not document and CRON_FILE.search(path) is not None
    docker = language == "dockerfile" or not document and "dockerfile" in name
    windows = language in ("powershell", "batch")
    if name.endswith(_HCL) or language in ("hcl", "terraform", "tf", "nomad"):
        yield from _of_hcl(path, text, first_line, document, package)
        return
    if not (unit or table or docker or windows):
        return
    if windows and language == "powershell" and "`\n" in text:  # a line that goes on; the rows after it stay as empty lines
        text = re.sub(r"(?:[^\n]*`\n)+[^\n]*", lambda found: found.group().replace("`\n", " ") + "\n" * found.group().count("`\n"), text)
    for row, line in enumerate(text.split("\n")):
        line = squeezed(line)
        if not wanted(line) or re.match(r"\s*(?:#|rem\b|::)", line, re.IGNORECASE):
            continue
        command = None
        if unit and (found := _UNIT_LINE.match(line)) is not None:
            command = found.group(1)
        elif docker and (found := _ENTRY_LINE.match(line)) is not None:
            command = _joined(found.group(1))
        elif table and (found := _SCHEDULE.match(line)) is not None:
            command = re.sub(r"^(?:root|\w+)\s+(?=[/~$])", "", line[found.end():])
        elif windows and (found := _PS_LINE.match(line)) is not None and _PS_PROGRAM.fullmatch(re.split(r"[\\/]", found.group(1))[-1]) is not None:
            command = re.sub(r"^\s*&\s*", "", line).replace("\\", "/")
        if command is not None:
            yield _shell(path, command, first_line + row, document, package)


def squeezed(line: str) -> str:
    """A line without its long runs of white space, which a client reads as one space: padding must not hide what follows it."""
    return re.sub(r"[ \t\u00a0]{8,}", " ", line) if len(line) > 2000 else line


def _of_hcl(path: str, text: str, first_line: int, document: bool, package: Package) -> Iterator[Place]:
    """The commands of a Terraform, Packer or Nomad file: the texts its heredocs hold (a machine's start script) and what `command`
    and the options like it are given, with the `args` beside it."""
    rows = text.split("\n")
    row = 0
    while row < len(rows):
        opened = _HCL_HEREDOC.search(rows[row])
        if opened is not None:
            end = next((at for at in range(row + 1, len(rows)) if rows[at].strip() == opened.group(1)), len(rows))
            body = rows[row + 1:end]
            deep = min((len(line) - len(line.lstrip()) for line in body if line.strip()), default=0)
            held = "\n".join(line[deep:] for line in body)
            if wanted(held):
                yield _shell(path, held, first_line + row + 1, document, package)
            row = end + 1
            continue
        found = _HCL_COMMAND.match(rows[row])
        if found is not None:
            value = found.group(1)
            command = _joined(value) if value.startswith("[") else value[1:-1].replace('\\"', '"')
            more = _HCL_ARGS.search("\n".join(rows[max(0, row - 6):row + 8]))
            command += " " + _joined(more.group(1)) if more is not None else ""
            if wanted(command):
                yield _shell(path, command, first_line + row, document, package)
        row += 1


def _of_yaml(path: str, text: str, first_line: int, package: Package) -> Iterator[Place]:
    """The commands of a YAML file: block texts (`run: |`, `command: >`), and lists of words (`args:` one word a line)."""
    rows = text.split("\n")
    row = 0
    while row < len(rows):
        block = _YAML_BLOCK.match(rows[row])
        if block is not None:
            deep, end = len(block.group(1)), row + 1
            while end < len(rows) and (not rows[end].strip() or len(rows[end]) - len(rows[end].lstrip()) > deep):
                end += 1
            body = rows[row + 1:end]
            inner = min((len(line) - len(line.lstrip()) for line in body if line.strip()), default=0)
            folded = re.search(r">[-+\d]*\s*$", rows[row]) is not None
            held = (" " if folded else "\n").join(line[inner:] for line in body)
            if wanted(held):
                place = _shell(path, held.replace("$$", "$"), first_line + row + 1, False, package)
                place.nested = folded
                yield place
            row = end
            continue
        item = _YAML_ITEM.match(rows[row])
        if item is not None:
            end, words = row, []
            while end < len(rows) and (more := _YAML_ITEM.match(rows[end])) is not None and more.group(1) == item.group(1):
                words.append(more.group(3))
                end += 1
            held = " ".join(textmap.quote(word) for word in words)
            if len(words) > 1 and any(word.startswith("-") for word in words) and wanted(held):
                place = _shell(path, held, first_line + row, False, package)
                place.nested = True
                yield place
            row = end
            continue
        row += 1


def _shell(path: str, text: str, first_line: int, document: bool, package: Package | None, meter: Any = None) -> Place:
    source = textmap.Source(path, "bash", "bash", text, first_line, package.meter if package is not None else meter)
    return Place(path, "bash", text, first_line, document, source)


def _of_file(path: str, text: str, package: Package) -> Iterator[Place]:
    name = path.rpartition("/")[2].lower()
    dot = name.rfind(".")
    suffix = name[dot:] if dot >= 0 else ""
    lang = FOREIGN.get(suffix)
    yield from of_lines(path, text, 1, False, package, lang or "")
    if lang in ("powershell", "batch", "ruby"):
        return  # a source of the reading map
    shebang = _FOREIGN_SHEBANG.match(text)
    if lang is None and shebang is not None:
        lang = {"gawk": "awk"}.get(shebang.group(1), shebang.group(1))
    if lang is None and "<?php" in text[:2000].lower() and not suffix.startswith((".py", ".js", ".ts", ".sh")):
        lang = "php"
    if lang is not None:
        yield Place(path, lang, text, 1, False)
    elif suffix in (".yml", ".yaml"):
        yield from _of_yaml(path, text, 1, package)
        runs = _CI_FILE.search(path) is not None or re.search(r"(?m)^[ \t]+cmds\s*:", text) is not None or \
            re.search(r"(?m)^[ \t]+(?:before_|after_)?script\s*:", text) is not None and re.search(r"(?m)^(?:stages\s*:|\s+stage\s*:)", text) is not None
        above: list[tuple[int, str]] = []  # the keys the line stands under
        for row, line in enumerate(text.split("\n")):
            held = _YAML_ANY_KEY.match(line)
            deep = len(line) - len(line.lstrip())
            item = line.lstrip().startswith("- ")
            if line.strip():
                while above and (above[-1][0] > deep or above[-1][0] == deep and not item):
                    above.pop()
            under = above[-1][1] if above else ""
            if held is not None:
                above.append((len(held.group(1)) + len(held.group(2)), held.group(3).lower()))
            line = squeezed(line)
            if wanted(line):
                key = _YAML_KEY.match(line)
                command = _joined(key.group(2) if key is not None else re.sub(r"^\s*(?:-\s+)+", "", line).strip())
                if len(command) > 1 and command[0] == command[-1] and command[0] in "\"'":
                    command = command[1:-1]
                run = _YAML_RUNS.match(line) is not None or runs and item and key is None and under in _CI_KEYS
                yield _shell(path, command, row + 1, not run, package)


_ALONE = re.compile(r"[ \t]{0,12}(?:(?:[-*+]|\d{1,3}[.)])[ \t]{1,4})?(?=(?:sudo[ \t]+)?(?:/(?:usr/)?bin/)?(?:(?:ba|z|da|k)?sh[ \t]+-|python[\d.]*[ \t]+-c\b|perl[ \t]+-|php[ \t]+-r|ruby[ \t]+-|node[ \t]+-e|(?:nc|ncat|netcat|socat|mkfifo|telnet)[ \t]+\S))")


def _outside_fences(unit: Any, package: Package) -> Iterator[Place]:
    """The commands of a Markdown file that no fence, span or indented block of the text itself holds: a fence inside a blockquote, and
    a line that is a command of its own, such as the one below a numbered step."""
    from spellwarden_scan.rules import context

    blocks = [block for block in package.code_blocks if block.path == unit.path]
    fenced = {number for block in blocks for number in range(block.first_line - 1, block.first_line + block.line_count + 1)}
    for block in context.quoted_blocks(unit, blocks):
        fenced.update(range(block.first_line - 1, block.first_line + block.line_count + 1))
        if wanted(block.text):
            lang = FENCES.get(block.language)
            yield Place(unit.path, lang, block.text, block.first_line, True) if lang is not None else _shell(unit.path, block.text, block.first_line, True, package)
    for number, line in enumerate(unit.lines, 1):
        if number not in fenced and len(line) <= textmap.LINE_MAX and (start := _ALONE.match(line) or "$" in line and _ALONE.match(_in_one_piece(line))) and wanted(line):
            yield _shell(unit.path, line[start.end():], number, True, package)


def _spans(unit: Any, package: Package) -> Iterator[Place]:
    """The code spans of the lines of a Markdown file that no fenced block holds."""
    fenced: set[int] = set()
    for block in package.code_blocks:
        if block.path == unit.path:
            fenced.update(range(block.first_line - 1, block.first_line + block.text.count("\n") + 1))
    for number, line in enumerate(unit.lines, 1):
        if number in fenced or "`" not in line or not wanted(line):
            continue
        for span in _SPAN.finditer(line):
            command = span.group(2).strip()
            if " " in command and wanted(command):
                yield _shell(unit.path, command, number, True, package)


# --- the commands of a shell text ---------------------------------------------------------------------------------------------

_BUDGET = 4_000_000  # characters of values put in the place of names, and commands read again for another value, in one text
_INNER = 100_000  # characters of the texts that the commands of one text run, all depths together, or twice its own length when that is more
_CHOICES = 16  # values of a name that is given more than one
_CALL = re.compile(r"[A-Za-z_][\w:.-]*")
_ARRAY = re.compile(r"\"?\$\{([A-Za-z_]\w*)\[(?:[@*]|(\d{1,4}))\]\}\"?")
_ALL_GIVEN = re.compile(r"\"?\$(?:[@*]|\{[@*]\})\"?")
_NOT_ALWAYS = frozenset({"if_statement", "elif_clause", "else_clause", "case_item", "while_statement", "for_statement", "c_style_for_statement"})
_LOCAL = frozenset({"local", "declare", "typeset"})
_DEFAULT = re.compile(r"\$\{[\w@*]+:?[-=]")


@dataclass(frozen=True)
class _Value:
    """What a name holds: one text, a list of words, or several of them, of which `key` says what decides."""
    options: tuple[Any, ...]
    key: Any = None


_LETTERS = 14  # `read` has eleven options: a name behind more letters than these stands behind one that is said twice
# the commands that give the names among their words a value (`printf` only behind `-v`), and the name that has it when they name none
_READS_INTO = {"read": "REPLY", "mapfile": "MAPFILE", "readarray": "MAPFILE", "getopts": "OPTARG", "printf": ""}


class _Names:
    """The values a shell text gives its names: assignments, the words of a `for` loop, and what a function of the text is called with.
    A name that is only sometimes given a new value may hold either; a rule sees each of them. Each value is worked out once, in
    the order of the text. When the budget is gone, a name stays as written and `past` is true."""

    def __init__(self, source: textmap.Source) -> None:
        self.source, self.left, self.past = source, _BUDGET, False
        self.short = False  # a name was asked for that has more values than are followed
        self.many: set[int] = set()  # the functions with more calls than are followed
        self.ends: dict[str, list[int]] = {}
        self.given: dict[str, list[tuple[int, bool, bool, _Value]]] = {}  # (function, only there, only sometimes, value)
        self.starts: list[int] = []  # of the functions
        self.functions: list[tuple[int, int, str]] = []  # (end, the function around it, name)
        self.calls: dict[int, list[tuple[str, ...]]] = {}
        self.folders: list[tuple[int, str]] = []  # (position, the folder from there on), see `_moved`
        self._read()

    def spend(self, cost: int) -> bool:
        self.left -= cost
        self.past = self.past or self.left < 0
        return self.left >= 0

    def _read(self) -> None:
        source, assigned, calls, moves = self.source, [], [], []
        nested: list[int] = []
        pending = [(source.root, False, float("inf"), False)]
        while pending:
            node, sometimes, until, local = pending.pop()
            if source.meter is not None:
                source.meter.tick(1, source.path)
            kind = node.type
            if kind == "function_definition":
                while nested and self.functions[nested[-1]][0] <= node.start_byte:
                    nested.pop()
                name = node.child_by_field_name("name")
                self.starts.append(node.start_byte)
                self.functions.append((node.end_byte, nested[-1] if nested else -1, textread.text(name) if name is not None else ""))
                nested.append(len(self.functions) - 1)
                sometimes = False
            elif kind == "variable_assignment":
                assigned.append((node.end_byte, node, sometimes, local))
            elif kind == "for_statement":
                assigned.append((node.start_byte, node, sometimes, False))
            elif kind == "command":
                called = node.child_by_field_name("name")
                word = textread.text(called) if called is not None and called.end_byte - called.start_byte < 200 else ""
                if word in ("cd", "pushd", "popd"):
                    moves.append((node.end_byte, until, node))
                else:
                    word = word.strip("\\\"'")
                    if word in ("command", "builtin"):
                        word = next((text for kid in textread.kids(node) if kid.type != "command_name" and (text := textread.text(kid)[:20].strip("\\\"'")) in _READS_INTO), word)
                    if word in _READS_INTO:
                        assigned.append((node.end_byte, node, True, False))
                if _CALL.fullmatch(word):
                    calls.append((word, node))
            elif kind in ("subshell", "command_substitution"):
                until = min(until, node.end_byte)
            elif kind == "declaration_command":
                local = bool(node.children) and textread.text(node.children[0]) in _LOCAL
            sometimes = sometimes or kind in _NOT_ALWAYS
            children = node.children
            for index in range(len(children) - 1, -1, -1):
                pending.append((children[index], sometimes or kind == "list" and index > 0, until, local))
        assigned.sort(key=lambda one: one[0])
        by_name: dict[str, list[Any]] = {}
        known = {name for _end, _around, name in self.functions}
        for word, node in calls:
            if word in known:
                by_name.setdefault(word, []).append(node)
        for name, found in by_name.items():
            if len(found) > _CHOICES:  # the calls that hold a wanted word first, then the ones with a name in them
                held = [(0 if wanted(text := textread.text(call)) else 1 if "$" in text else 2, call) for call in found]
                self.past = self.past or sum(rank == 0 for rank, _call in held) > _CHOICES
                by_name[name] = [call for _rank, call in sorted(held, key=lambda one: one[0])]
        # a function's own words are the ones of its calls, which stand below it: read, look at the calls, read again
        for _round in range(3 if by_name else 1):
            self.ends, self.given = {}, {}
            for end, node, sometimes, local in assigned:
                self._assign(end, node, sometimes, local)
            if not by_name:
                break
            before = self.calls
            self.many = {at for at, (_end, _around, name) in enumerate(self.functions) if len(by_name.get(name, ())) > _CHOICES}
            self.calls = {at: list(itertools.islice((words for call in by_name[name][:_CHOICES] for words in self._called(call)), _CHOICES))
                          for at, (_end, _around, name) in enumerate(self.functions) if name in by_name}
            if self.calls == before:
                break
        self._moved(sorted(moves, key=lambda one: one[0]))

    def _moved(self, moves: list[tuple[int, float, Any]]) -> None:
        """Goes through the `cd`, `pushd` and `popd` of a text in their order, as the shell does: with the folder before the last one and
        the pile of `pushd`. What a subshell does ends with it. "" is the folder the text starts in, `AWAY` one that is not known."""
        now = _Folders()
        around: list[tuple[float, _Folders]] = []  # what holds again behind each subshell that is open
        data, first = (self.source.root.text or b"", self.source.root.start_byte) if moves else (b"", 0)

        def leave(position: float) -> None:
            nonlocal now
            while around and around[-1][0] <= position:
                end, now = around.pop()
                self.folders.append((int(end), now.here))

        for end, until, node in moves:
            leave(end)  # also a subshell in the words of this very command
            if until != float("inf") and (not around or around[-1][0] > until):
                around.append((until, now))
            words = self._words(node, {}, {})
            now = now.after(textread.text(node.child_by_field_name("name")), words if words else _to_fill_in(node, data, first))
            self.folders.append((end, now.here))
        leave(float("inf"))

    def _called(self, command: Any) -> Iterator[tuple[str, ...]]:
        """What a call gives a function, once for each value of the first name with several (`for rc in a b; do add "$rc"; done`)."""
        used: dict[Any, int] = {}
        yield self._words(command, {}, used)
        for key, count in itertools.islice(used.items(), 1):
            yield from (self._words(command, {key: pick}, {}) for pick in range(1, count))

    def _words(self, command: Any, pick: dict[Any, int], used: dict[Any, int]) -> tuple[str, ...]:
        resolve = self.at(command.start_byte, pick, used)
        return tuple(self.word(kid, resolve) for kid in textread.kids(command) if kid.type not in ("command_name", "file_redirect", "variable_assignment"))

    def word(self, node: Any, resolve: textread.Resolver) -> str:
        """`word_of`, within the budget."""
        return word_of(node, resolve) if self.spend(node.end_byte - node.start_byte) else ""

    def function_at(self, position: int) -> int:
        at = bisect.bisect_right(self.starts, position) - 1
        while at >= 0 and self.functions[at][0] <= position and self.spend(1):
            at = self.functions[at][1]
        return at

    def _assign(self, end: int, node: Any, sometimes: bool, local: bool) -> None:
        function = self.function_at(node.start_byte)
        if node.type == "command":  # what is read is not known: each word may be one of the names, and what a name held before is kept beside it
            for name in self._read_into(node):
                unknown = (function, local, True, _Value((f"${name}",)))
                if self.given.get(name, [None])[-1] != unknown:  # said once, however often it is read
                    self.ends.setdefault(name, []).append(end)
                    self.given.setdefault(name, []).append(unknown)
            return
        if node.type == "for_statement":
            name = textread.text(node.child_by_field_name("variable"))
            position = node.start_byte
            found: list[Any] = []
            for each in node.children_by_field_name("value"):
                if not self.spend(1):
                    break
                held = self._value(each, position)
                found.extend(held.options)
            value = _Value(tuple(dict.fromkeys(found)), node.id) if found else None
        else:
            name = textread.text(node.child_by_field_name("name"))
            held = node.child_by_field_name("value")
            value = self._value(held, node.start_byte) if held is not None else _Value(("",))
            if value is not None and any(textread.text(kid) == "+=" for kid in node.children[:3]):
                before = self.lookup(name, node.start_byte)
                value = _Value((_joined_values(before.options[0], value.options[0]),)) if before is not None and self.spend(_size(before.options[0])) else value
        if value is None and name and self.lookup(name, node.start_byte) is not None:  # a command gives it a new value: not known, beside the one it had
            value, sometimes = _Value((f"${name}",)), True
        if value is not None:
            self.ends.setdefault(name, []).append(end)
            self.given.setdefault(name, []).append((function, local, sometimes, value))

    def _read_into(self, command: Any) -> list[str]:
        """The names a command such as `read` may give a value: each of its words that can be one, also behind an option (`-aNAME`)."""
        words = [self.word(kid, lambda _name: None) for kid in textread.kids(command) if kid.type not in ("command_name", "file_redirect", "herestring_redirect", "variable_assignment")]
        called = next((word for word in (textread.text(command.child_by_field_name("name")).strip("\\\"'"), *words) if word in _READS_INTO), "")
        if called == "printf":
            words = [word[2:] or following for word, following in itertools.pairwise([*words, ""]) if word.startswith("-v")]
        # one name too many costs a second value, one too few hides what the name holds: so every word, every end of an option, and the name it has without one
        names = [found[1] for word in words if (found := re.fullmatch(r"([A-Za-z_]\w*)(?:\[[^\]]*\])?", word)) is not None]
        for word in words:
            if re.fullmatch(r"-[a-zA-Z]\w+", word):
                names += [word[at:] for at in range(2, min(len(word), _LETTERS)) if not word[at].isdigit()]
                self.past = self.past or re.match(rf"-[a-zA-Z]{{{_LETTERS - 1}}}", word) is not None and re.search(r"(.).*\1", word[1:_LETTERS]) is not None  # more letters than options
        return list(dict.fromkeys([*names, *filter(None, [_READS_INTO[called]])])) if called else []

    def _value(self, node: Any, position: int) -> _Value:
        """The value of a word, an array or a text; as written where a part of it is not known."""
        used: dict[Any, int] = {}
        first = self._text(node, position, {}, used)
        if not used:
            return _Value((first,))
        key, count = next(iter(used.items()))
        return _Value((first, *(self._text(node, position, {key: pick}, {}) for pick in range(1, count) if self.spend(1))), key)

    def _text(self, node: Any, position: int, pick: dict[Any, int], used: dict[Any, int]) -> Any:
        resolve = self.at(position, pick, used)
        if node.type == "array":
            return tuple(self.word(kid, resolve) for kid in textread.kids(node))
        value = textread.sh_value(node, resolve) if self.spend(node.end_byte - node.start_byte) else None
        if value is not None:
            return value if len(value) <= 200 or self.spend(len(value)) else ""
        if node.end_byte - node.start_byte > 10_000 or (raw := node.text) and (b"$(" in raw or b"`" in raw or b"<(" in raw):
            return None
        return self.word(node, resolve)

    def lookup(self, name: str, position: int) -> _Value | None:
        """What `name` holds at `position`: the last value it was given, with those before it that a branch may have left in place."""
        ends = self.ends.get(name)
        if ends is None:
            return None
        last = at = bisect.bisect_right(ends, position) - 1
        function = self.function_at(position) if self.functions else -1
        found: list[_Value] = []
        while at >= 0 and self.spend(1):
            if len(found) >= _CHOICES:
                self.past = self.short = True  # there are more values than are followed: said, not left out
                break
            home, local, sometimes, value = self.given[name][at]
            at -= 1
            if local and home != function:
                continue
            if value not in found:
                found.append(value)
            if not sometimes and (home == function or home == -1):
                break
        if not found:
            return None
        if len(found) == 1:
            return found[0]
        options = tuple(dict.fromkeys(option for value in found for option in value.options))[:_CHOICES]
        return _Value(options, (name, last)) if len(options) > 1 else _Value(options)

    def at(self, position: int, pick: dict[Any, int], used: dict[Any, int]) -> textread.Resolver:
        """The value of a name at a place of the text. `pick` chooses among several values, `used` learns which names have several."""
        def value(name: str) -> str | None:
            held = self.held(name, position, pick, used)
            if held is None or not self.spend(_size(held) + 1):
                return None
            return held if isinstance(held, str) else " ".join(held)
        return value

    def held(self, name: str, position: int, pick: dict[Any, int], used: dict[Any, int]) -> Any:
        if name.isdigit() or name in ("@", "*"):
            function = self.function_at(position)
            calls = self.calls.get(function)
            if not calls:
                return None
            if len(calls) > 1:
                used["call", function] = len(calls)
            self.short = self.short or function in self.many
            words = calls[min(pick.get(("call", function), 0), len(calls) - 1)]
            if name in ("@", "*"):
                return words
            return words[int(name) - 1] if len(name) < 3 and 0 < int(name) <= len(words) else None
        found = self.lookup(name, position)
        if found is None:
            return None
        if len(found.options) > 1:
            used[found.key] = len(found.options)
        return found.options[min(pick.get(found.key, 0), len(found.options) - 1)]

    def folder(self, position: int) -> str:
        found = bisect.bisect_right(self.folders, position, key=lambda one: one[0]) - 1
        return self.folders[found][1] if found >= 0 else ""


AWAY = "$OLDPWD"  # a folder that is not known: `popd` with nothing on the pile, `cd -` before any `cd`. A reader takes it for one outside
_FOLDER_PARTS = 32  # a folder that is further down is not known
_PILE = 64


_BLANK = re.compile(rb"\s{0,9}(<[A-Za-z][\w .-]{0,60}>)[ \t]{0,9}(?=&&|\|\||[;)#\r\n]|\Z)")


def _to_fill_in(node: Any, data: bytes, first: int) -> tuple[str, ...]:
    """`cd <project-dir>`: a folder that the reader puts in. No shell runs it as it stands, since nothing follows the `>`; without that it
    would be a `cd` home with its input from a file. `data` is the text, whose first byte is byte `first` of its tree."""
    place = node.end_byte - first
    found = _BLANK.match(data, place, place + 100)
    return (found[1].decode("utf-8", "replace"),) if found is not None else ()


@dataclass(frozen=True)
class _Folders:
    """Where a shell stands, where it stood before, and what `pushd` put aside, the last one first."""
    here: str = ""
    before: str = AWAY
    pile: tuple[str, ...] = ()

    def after(self, name: str, words: tuple[str, ...]) -> _Folders:
        """The folders behind one command. One that fails leaves the shell where it is; a text that has not moved yet may go on from another
        one, whose folders are not known."""
        failed = self if self.here else _Folders(AWAY)
        stays = name != "cd" and "-n" in words
        words = tuple(word for word in words if word == "-" or not re.fullmatch(r"-[LPen@]*-?", word))
        turn = re.fullmatch(r"([+-])(\d{1,4})", words[0]) if len(words) == 1 and name != "cd" else None
        if turn is not None or name == "popd" or name == "pushd" and not words:
            held = (self.here, *self.pile)
            count = 0 if turn is None and name == "popd" else 1 if turn is None else int(turn[2]) if turn[1] == "+" else len(held) - 1 - int(turn[2])
            if len(held) < 2 or not 0 <= count < len(held) or turn is None and words:
                return failed
            if name == "popd":
                held = held[:count] + held[count + 1:] if not stays else held[:1] + held[2:]
            else:
                held = (held[1], held[0], *held[2:]) if turn is None else held[count:] + held[:count]
            return _Folders(held[0], self.here if held[0] != self.here else self.before, held[1:])
        if len(words) > 1:
            return failed
        word = words[0] if words else "~"
        goes = self.before if word == "-" else self.to(word)
        if word == "-" and goes == AWAY:
            return failed
        if name == "cd":
            return _Folders(goes, self.here, self.pile)
        pile = (goes, *self.pile) if stays else (self.here, *self.pile)
        pile = pile if len(pile) <= _PILE else (*pile[:_PILE - 1], AWAY)
        return _Folders(self.here, self.before, pile) if stays else _Folders(goes, self.here, pile)

    def to(self, word: str) -> str:
        goes = whole_path(word, self.here) if word else self.here
        return AWAY if goes.count("/") > _FOLDER_PARTS else "" if goes == "." else goes


def _size(value: Any) -> int:
    return len(value) if isinstance(value, str) else sum(map(len, value)) if value is not None else 0


def _joined_values(before: Any, after: Any) -> Any:
    if isinstance(before, tuple) or isinstance(after, tuple):
        return (before if isinstance(before, tuple) else (before,) if before else ()) + (after if isinstance(after, tuple) else (after,) if after else ())
    return (before or "") + (after or "")


def word_of(node: Any, resolve: textread.Resolver) -> str:
    """The value of a word; where the file gives an expansion no value, the word without its quotes, that expansion as written."""
    value = textread.sh_value(node, resolve)
    if value is not None:
        return value
    raw = textread.text(node)
    if len(raw) > 1 and raw[0] == raw[-1] and raw[0] in "\"'":
        raw = raw[1:-1]
    return _ASSIGNMENT_IN_WORD.sub(lambda match: resolve(match.group(1)) or match.group(), raw.replace('"', "").replace("'", ""))


class _Whole:
    """A command whose program is given by its name in one piece, before the words behind it."""
    type = "command"

    def __init__(self, name: Any, args: list[Any]) -> None:
        self.name, self.children = name, args

    def child_by_field_name(self, field: str) -> Any:
        return self.name if field == "name" else None


def _may_be_nothing(node: Any) -> bool:
    """Whether an expansion can leave nothing in a word: that of a name, whatever it does with the value. `${#Z}`, `$?` and `$$` never do, nor does
    `${Z:-a}`, and `${Z:?}` stops there."""
    if node.type not in ("simple_expansion", "expansion"):
        return False
    inner = [kid for kid in node.children if kid.type not in ("$", "${", "}")]
    inner = inner[1:] if inner and inner[0].type == "!" else inner
    first = inner[0].child_by_field_name("name") if inner and inner[0].type == "subscript" else inner[0] if inner else None
    if first is None or first.type not in ("variable_name", "special_variable_name") or first.type == "special_variable_name" and textread.text(first) not in ("@", "*", "!") or textread.text(first) == "0":
        return False
    sign = next((at for at, kid in enumerate(inner) if kid.end_byte - kid.start_byte == 2 and textread.text(kid) in (":-", ":=", ":?")), None)
    if sign is None:
        return True
    return textread.text(inner[sign]) != ":?" and not any(textread.sh_value(kid) for kid in inner[sign + 1:])


def _pieces(node: Any, resolve: textread.Resolver) -> Iterator[tuple[str, bool]]:
    """`(text, maybe)` for the parts of a word. `maybe`: a name gives it, and it may be missing when the command runs; the text is empty where the file
    gives the name no value. What is there but not known (`$(x)`) is given as written."""
    if node.type in ("command_name", "concatenation", "string"):
        for kid in node.children:
            if kid.type == "string_content":
                yield textread._dq_unescape(textread.text(kid)), False
            elif kid.type != '"':
                yield from _pieces(kid, resolve)
        return
    if node.type == "simple_expansion" and (called := _CALLED.fullmatch(textread.text(node))) is not None:  # `$1url` is `$1` and `url`: the tree takes it for one name
        yield resolve(called[1]) or "", True
        yield called[2], False
        return
    value, maybe = textread.sh_value(node, resolve), _may_be_nothing(node)
    yield value if value is not None else "" if maybe else textread.text(node), maybe


def _whole_name(node: Any, names: _Names, resolve: textread.Resolver) -> str:
    """The word that names a program, with the pieces of the name put together (`_put_in_one`), or with the values the file gives; empty where it is no
    name in pieces. Each such value may be there or not: with the most of them there."""
    if not names.spend(node.end_byte - node.start_byte):
        return ""
    folder, name = list[str](), list[tuple[str, bool]]()
    for text, maybe in _pieces(node, resolve):
        if "/" in text:
            above, _stroke, text = text.rpartition("/")
            folder += [*(held for held, _maybe in name), above, "/"]
            name = []
        name.append((text.lower(), maybe))
    read: set[tuple[str, int]] = {("", 0)}  # what the pieces so far can make, and whether something is missing in it: 0, 1 behind its last letter, 2
    for text, maybe in name:
        more = {(whole, 2 * bool(gap)) for start, gap in read if text and (whole := start + text) in _beginnings()}
        read = more | {(start, gap or int(start != "")) for start, gap in read} if maybe else more if text else read
    plain = [text for text, maybe in name if text and not maybe]
    put_together = any(maybe and text for text, maybe in name) and sum(bool(text) for text, _maybe in name) > 1 and _known_names().isdisjoint(plain)  # `A=cu`, then `${A}rl`
    whole = max((made for made, gap in read if (gap == 2 or put_together and not gap) and made in _known_names()), key=lambda made: (len(made), made), default="")
    return "".join(folder) + whole if whole else ""


def _with_a_whole_name(cmd: textread.Cmd, names: _Names, resolve: textread.Resolver, put: list[tuple[Any, str]] | None = None, *, also: bool = False) -> textread.Cmd:
    """The command with a name that stands in pieces (`c${Z}url`) read as the program they make, also behind a wrapper: where the file does not say what
    the name is, and with `also` where it does. `put` learns the word of each such name and what it is read as."""
    for turn in itertools.count():
        if cmd.name and not also or cmd.head is None or not (word := _whole_name(cmd.head, names, resolve)):
            return cmd
        if turn == _WRAPPERS:
            names.past = True
            return cmd
        if put is not None:
            put.append((cmd.head, word))
        cmd = textread.shell_command(_Whole(textread._SplitWord(cmd.head, word), cmd.args), resolve) or cmd
    return cmd


def with_whole_names(source: textmap.Source, held: list[Step] | None = None, cut: list[tuple[str, int]] | None = None) -> tuple[dict[int, str], list[tuple[int, str]]]:
    """The rows of a shell text that name a program in pieces, by their number from 0, as they read with the name in one: for the rules that look
    for a word in a row before they read its commands. A text that a command of it runs (`sh -c '...'`, a here-document) is read the same way where it
    stands; one that stands there in another form, with marks of its own, is given apart, as `(line, text)`. `held`: the commands of the text, when
    somebody has read them; `cut` learns the place of a text that nobody can follow to its end."""
    if source.lang != "bash" or not may_hold_pieces(source.text):
        return {}, []
    short = list[int]()
    try:
        found = _with_whole_names(source, held, short)
    except FAULTS:  # a nesting no person writes
        found, short = ({}, []), [0]
    if cut is not None:
        cut.extend((source.path, source.first_line + row) for row in short)
    return found


def _with_whole_names(source: textmap.Source, held: list[Step] | None, short: list[int]) -> tuple[dict[int, str], list[tuple[int, str]]]:
    """`short` learns the rows of what has more to work out than is read."""
    if source.root is None:
        return {}, []
    if held is None:
        held = list(steps(Place(source.path, "bash", source.text, source.first_line, False, source, every=True)))
    run: dict[str, Place] = {}  # the texts its commands run
    for step in held:
        if step.place.source is not source and "$" in step.place.text:
            run.setdefault(step.place.text.strip("\n"), step.place)
    read: dict[str, dict[int, str]] = {}  # their rows with whole names
    inside: set[str] = set()  # those that stand in the text, or in another one, as they are run

    def rows_of(text: str) -> dict[int, str]:
        if text not in read:
            place, read[text] = run[text], {}
            if may_hold_pieces(text) and place.source.root is not None:
                above, left_out = len(place.text) - len(place.text.lstrip("\n")), list[int]()
                read[text] = {row - above: whole for row, whole in _rows(place.source, place.facts.get("names") or _Names(place.source), texts_in, left_out).items()}
                if left_out:
                    short.append(max(place.first_line - source.first_line, 0))
        return read[text]

    def texts_in(text: str) -> dict[int, str]:
        if text not in run:
            return {}
        inside.add(text)
        return rows_of(text)

    rows, apart = _rows(source, _Names(source), texts_in, short), list[tuple[int, str]]()
    for text, place in run.items():  # the outer ones first
        if text not in inside and (whole := rows_of(text)):
            apart.append((place.first_line, "\n".join(whole.get(row, line) for row, line in enumerate(text.split("\n")))))
    return rows, apart


def _inner_texts(source: textmap.Source) -> Iterator[tuple[int, int, str]]:
    """`(row, column, text)` of what stands between marks, and in here-documents, as written; the column in bytes."""
    for node in source.of_kind("raw_string", "string", "heredoc_body"):
        row, column = node.start_point
        text = textread.text(node)
        if "$" in text:
            text, column = (text, column) if node.type == "heredoc_body" else (text[1:-1], column + 1)
            begins = len(text) - len(text.lstrip("\n"))
            yield row + begins, 0 if begins else column, text.strip("\n")


def _naming(node: Any) -> list[Any]:
    """The words of a command up to the last one that can name its program and has a name of the text beside other letters; none where no word does."""
    called = node.child_by_field_name("name")
    if called is None or b"$" not in (called.text or b"") and textread.base_name(textread.sh_value(called) or "") not in _STARTS:
        return []
    words = [each.children[0] if each.type == "command_name" and each.children else each for each in node.children[:_HEADS]]
    last = max((at for at, word in enumerate(words) if b"$" in (word.text or b"") and _PIECED.search(textread.text(word)) is not None), default=-1)
    return words[:last + 1]


def _resolvers(node: Any, names: _Names) -> Iterator[textread.Resolver]:
    """The values that the names in a command can have together, as far as they name its program: the last ones first. `names.short` says afterwards that
    there are more of them than were given."""
    names.short = False
    if b"$" not in (node.text or b""):
        return
    used: dict[Any, int] = {}
    resolve = names.at(node.start_byte, {}, used)
    words = _naming(node)
    for word in words:
        textread.sh_value(word, resolve)
    short = names.short
    yield resolve
    for picks in itertools.islice(itertools.product(*(range(count) for count in used.values())), 1, None) if used else ():
        if not names.spend(200 + node.end_byte - node.start_byte):
            break
        yield names.at(node.start_byte, dict(zip(used, picks, strict=True)), {})
    names.short = bool(words) and (short or names.left < 0) and any(_fits(textread.text(word)) for word in words)


def _rows(source: textmap.Source, names: _Names, texts_in: Callable[[str], dict[int, str]], short: list[int]) -> dict[int, str]:
    """`short` learns the row of a command whose name in pieces has more values than are tried."""
    put = list[tuple[Any, str]]()
    for node in source.of_kind("command"):
        known = len(put)
        for resolve in _resolvers(node, names):
            cmd = textread.shell_command(node, resolve)
            if cmd is not None:
                _with_a_whole_name(cmd, names, resolve, put, also=True)
            if len(put) > known:
                break
        else:
            if names.short:
                short.append(node.start_point[0])
    pieces = [(*word.start_point, word.end_point, f'"{whole}"' if " " in whole else whole) for word, whole in put if not isinstance(word, textread._SplitWord)]
    for row, column, text in _inner_texts(source):
        if whole_rows := texts_in(text):
            lines = text.split("\n")
            for at, whole in whole_rows.items():
                start = 0 if at else column
                pieces.append((row + at, start, (row + at, start + len(lines[at].encode("utf-8", "surrogatepass"))), whole))
    rows, parts = source.text.split("\n") if pieces else [], dict[int, tuple[bytes, list[bytes], list[int]]]()
    for row, start, (last, end), whole in sorted(pieces, key=lambda one: (one[0], one[1], -one[2][1])):
        if row != last or row >= len(rows):
            continue
        if row not in parts:
            parts[row] = rows[row].encode("utf-8", "surrogatepass"), [], [0]  # as bytes: the tree counts them
        raw, held, ends = parts[row]
        if start >= ends[-1]:  # not inside the one before it
            held += [raw[ends[-1]:start], whole.encode("utf-8", "surrogatepass")]
            ends.append(end)
    return {row: b"".join([*held, raw[ends[-1]:]]).decode("utf-8", "replace") for row, (raw, held, ends) in parts.items()}


_THROUGH = frozenset({"redirected_statement", "negated_command", "subshell", "compound_statement", "while_statement", "do_group", "list"})
_ENDS_GROUP = frozenset({"command_substitution", "process_substitution"})


class _Around:
    """What stands around the commands of one tree: the pipe, the redirections, the file a block writes to. Each node is climbed once."""

    def __init__(self, source: textmap.Source) -> None:
        from spellwarden_scan.rules import environment  # here: it reads commands with modules that read this one

        self.index = environment.aids_of(source, source.meter).index
        self.pipes: dict[int, Any] = {}
        self.groups: dict[int, Any] = {}
        self.written: dict[int, Written] = {}

    def pipe(self, node: Any) -> Any:
        """The outermost pipe a command is a stage of: `a | b 2>&1 | c` nests one in a redirected statement of the other."""
        path, found = [], None
        above = self.index[node.id]
        while above is not None:
            if above.id in self.pipes:
                found = self.pipes[above.id]
                break
            if above.type != "pipeline" and above.type not in _THROUGH:
                break
            path.append(above)
            above = self.index[above.id]
        for passed in reversed(path):
            found = found or (passed if passed.type == "pipeline" else None)
            self.pipes[passed.id] = found
        return found

    def group(self, node: Any) -> Any:
        """The node of the file that the nearest statement around `node` writes to; None for none."""
        path, found, inner = [], None, node
        above = self.index[node.id]
        while above is not None and above.type not in _ENDS_GROUP:
            if (inner.id, 0) in self.groups:
                found = self.groups[inner.id, 0]
                break
            path.append(inner)
            if above.type == "redirected_statement" and above.child_by_field_name("body") == inner:
                found = next((kids[0] for child in above.children if child.type == "file_redirect" and _writes_out(child)
                              and (kids := [kid for kid in child.named_children if kid.type not in ("file_descriptor", "ERROR")])), None)
                if found is not None:
                    break
            inner, above = above, self.index[above.id]
        for passed in path:
            self.groups[passed.id, 0] = found
        return found

    def statement(self, node: Any) -> Written:
        return self.written.setdefault(node.id, Written(node))


def _writes_out(redirect: Any) -> bool:
    """`>`, `>>` or `&>` of the standard output to a file, or any redirection that is a connection."""
    descriptor = next((textread.text(kid) for kid in redirect.children if kid.type == "file_descriptor"), "1")
    raw = textread.text(redirect)
    if "/dev/tcp/" in raw or "/dev/udp/" in raw:
        return True
    return descriptor == "1" and ">" in raw and "/dev/null" not in raw and re.search(r">&\s*\d", raw) is None


def _redirects(node: Any, word: Any, around: _Around) -> tuple[list[tuple[str, str, str]], str | None, Any, Any]:
    """The redirections of a command, those of the statements around it that it ends included, its here-document, the outermost
    statement, and the pipe a here-document opens (`cat <<EOF | sh`)."""
    found: list[tuple[str, str, str]] = []
    fed, outer, inner, direct, pipe = None, node, node, True, None
    given: list[tuple[int, Any]] = []  # each text for the input, by its place: of several the last one holds

    def gives(redirect: Any) -> None:
        if redirect.type not in ("herestring_redirect", "heredoc_redirect"):
            return
        if next((textread.text(kid) for kid in redirect.children if kid.type == "file_descriptor"), "0") == "0":
            body = redirect if redirect.type == "herestring_redirect" else next((kid for kid in redirect.children if kid.type == "heredoc_body"), None)
            if body is not None and (body.type == "heredoc_body" or body.named_children):
                given.append((redirect.start_byte, body))
        for kid in redirect.children if redirect.type == "heredoc_redirect" else ():  # `<<EOF <<< '...'`
            gives(kid)

    def last() -> str | None:
        body = max(given, key=lambda each: each[0])[1] if given else None
        return None if body is None else textread.text(body) if body.type == "heredoc_body" else word(body.named_children[-1])

    for child in node.children:  # `bash <<< '...'`
        gives(child)
    fed = last()
    for above in textread.ancestors(node, around.index):
        if above.type == "redirected_statement":
            if above.children[0] != inner:
                break
            for child in above.children:
                if child.type == "file_redirect":
                    descriptor = next((textread.text(kid) for kid in child.children if kid.type == "file_descriptor"), "")
                    operator = next((textread.text(kid) for kid in child.children if not kid.is_named and "<" in textread.text(kid) or ">" in textread.text(kid)), "")
                    targets = [kid for kid in child.named_children if kid.type not in ("file_descriptor", "ERROR")]
                    if targets:
                        found.append((descriptor, operator, word(targets[0])))
                elif child.type == "heredoc_redirect":
                    if direct:
                        gives(child)
                    for kid in child.children:  # `cat <<EOF > file`, `cat <<EOF | sh`
                        if kid.type == "file_redirect" and kid.named_children:
                            found.append(("", ">>" if ">>" in textread.text(kid) else ">", word(kid.named_children[-1])))
                        elif kid.type == "pipeline" and direct:
                            pipe = kid
                elif child.type == "herestring_redirect" and child.named_children:
                    gives(child)
            fed = last() if fed is None or direct else fed
        elif above.type in ("pipeline", "list"):
            if above.children[-1] != inner:
                break
            direct = direct and above.type == "list"
        elif above.type != "negated_command":
            break
        inner = above
        if above.type != "list":
            outer = above
    return found, fed, outer, pipe


def _words(node: Any, value: str | None, names: _Names, pick: dict[Any, int], used: dict[Any, int]) -> list[str]:
    """The words one argument gives: several for a list of the text (`"${ARGS[@]}"`, `"$@"`) and for a name without quotes."""
    if node.type in ("string", "expansion", "simple_expansion", "concatenation") and node.end_byte - node.start_byte < 200:
        raw = textread.text(node)
        found = _ARRAY.fullmatch(raw)
        if found is not None or _ALL_GIVEN.fullmatch(raw):
            held = names.held(found.group(1) if found is not None else "@", node.start_byte, pick, used)
            if isinstance(held, tuple) and names.spend(_size(held)):
                return list(held) if found is None or found.group(2) is None else list(held[int(found.group(2)):][:1])
        bare = node.type != "string" and not any(kid.type in ("string", "raw_string") for kid in node.children)
        if value is not None and bare and re.search(r"\s", value):
            return value.split() if "'" not in value and '"' not in value else [match.group(1) or match.group(2) or match.group(3) or "" for match in _SPLIT.finditer(value)]
    return [value if value is not None else ""]


_SPLIT = re.compile(r"\"([^\"]*)\"|'([^']*)'|(\S+)")


def _command(node: Any, place: Place, names: _Names, around: _Around, pick: dict[Any, int], used: dict[Any, int], also: bool = False) -> tuple[Step, Any] | None:
    """The step of a command node, and the node of its pipe. `also`: with a name in pieces in one although the file gives its parts a value; None where it
    holds no such name."""
    resolve = names.at(node.start_byte, pick, used)
    cmd = textread.shell_command(node, resolve)
    if cmd is None:
        return None
    if also and not cmd.name:
        return None
    whole = _with_a_whole_name(cmd, names, resolve, also=also)
    if also and whole is cmd:
        return None
    cmd = whole

    def word(each: Any) -> str:
        return names.word(each, resolve)

    def of(each: Any, value: str | None) -> list[str]:
        value = value if value is not None else word(each)
        if each.type not in ("word", "raw_string", "number") and _DEFAULT.search(value if len(value) < 200 else "") is None and len(value) < 40 and address(value) == LOCAL and _DEFAULT.search(raw := textread.text(each)):
            value = raw.strip("\"'")  # `${1:-localhost}`: this machine only when nobody says another
        return _words(each, value, names, pick, used)

    words = [each for arg, value in zip(cmd.args, cmd.words, strict=False) for each in of(arg, value)]
    name = cmd.name or ""
    if cmd.head is not None and (not name or cmd.head.type != "word"):
        head = cmd.head.named_children[0] if cmd.head.type == "command_name" and cmd.head.named_children else cmd.head
        first = _words(head, resolved if (resolved := textread.sh_value(head, resolve)) is not None else word(head), names, pick, used)
        if len(first) > 1:  # a name that holds a whole command, or the start of one
            line = " ".join(textmap.quote(each) for each in (*first, *words))
            inner = textread.shell_command(_first_command(line, place), None) if names.spend(20 * len(line)) and textread.base_name(first[0]) in textread.SHELL_WRAPPERS else None
            if inner is not None and inner.name:
                name, words = inner.name, [each or "" for each in inner.words]
            else:
                name, words = textread.base_name(first[0]), [*first[1:], *words]
        elif not name:
            name = textread.base_name(first[0] if first else "")
    name = name.lower() if ":" in name else name.lower().replace("\\", "")  # `\\rm` is `rm` without its alias; a path of Windows keeps its strokes
    if name == "busybox" and words:
        applet = _whole_name(cmd.args[0], names, resolve) if cmd.args else ""
        name, words = textread.base_name(applet or words[0]).lower(), words[1:]
    redirects, fed, outer, opened = _redirects(node, word, around)
    group = around.group(outer)
    step = Step(place, node.start_point[0], name.removesuffix(".exe"), words, node, around.statement(outer), redirects, fed=fed,
                group=word(group) if group is not None else "", folder=names.folder(node.start_byte), behind=names.folders[-1][1] if names.folders else "", head=word(cmd.head) if cmd.head is not None else name)
    return step, around.pipe(node) or opened


def _in_pieces(node: Any) -> bool:
    """Whether the word that names the program of a command, or one behind what starts it, has a name beside other letters."""
    called = node.child_by_field_name("name")
    if called is None:
        return False
    plain = b"$" not in (called.text or b"")
    if plain and textread.base_name(textread.sh_value(called) or "") not in _STARTS:
        return False
    return any(kid.type == "concatenation" or kid.type == "string" and len(kid.children) > 3 for each in ([called] if not plain else node.children[:_HEADS])
               for kid in (each.children[:1] if each.type == "command_name" else (each,)) if b"$" in (kid.text or b""))


def _first_command(line: str, place: Place) -> Any:
    root = textmap.Source(place.path, "bash", "bash", line, 1, place.source.meter).root
    return next((node for node in textread.descendants(root) if node.type == "command"), root)


def steps(place: Place) -> Iterator[Step]:
    """Every command of a shell place, and of the texts its commands run or write. A command that works on a name with several values
    is given once for each of them."""
    source = place.source
    if source is None or place.lang != "bash":
        return
    names, around = _Names(source), _Around(source)
    names.around = place.facts.get("names around")
    place.facts["names"] = names
    data, first = source.root.text or b"", source.root.start_byte
    pipes: dict[int, Pipe] = {}
    found: list[Step] = []
    for node in source.of_kind("command"):
        used: dict[Any, int] = {}
        built = _command(node, place, names, around, {}, used)
        if built is None:
            continue
        step, pipe = built
        end = step.written.node.end_byte
        follower = data[end - first:end - first + 40].lstrip(b" \t")  # the bytes: `next_sibling` costs the depth
        step.background = follower[:1] == b"&" and follower[1:2] not in (b"&", b">")
        if pipe is not None:
            step.pipeline = pipes.setdefault(pipe.id, Pipe())
            step.stage = len(step.pipeline.steps)
            step.pipeline.steps.append(step)
        found.append(step)
        pieced = _in_pieces(node)
        readings = ((picks, also) for picks in itertools.product(*(range(count) for count in used.values())) for also in ((False, True) if pieced else (False,)))
        for picks, also in itertools.islice(readings, 1, None) if used or pieced else ():  # the first one is the step itself
            if not names.spend(200 + node.end_byte - node.start_byte):
                break
            other = _command(node, place, names, around, dict(zip(used, picks, strict=True)), {}, also)
            if other is not None and (other[0].words, other[0].name, other[0].redirects, other[0].group) != (step.words, step.name, step.redirects, step.group):
                found.append(replace(other[0], background=step.background, pipeline=step.pipeline, stage=step.stage))
    if names.past:
        place.facts["past"] = True
    if place.depth < _DEPTH:  # what a command here runs is read from here, and not again where it shows in the text of the command around it
        own = place.facts.setdefault("own", {})
        for step in found:
            for program in _programs(step):
                own.setdefault((step.line, program), place.depth)
        place.facts["prints"] = {step.node.id: step for step in found if step.name in ("echo", "printf", "cat")}
    for step in found:
        yield step
        if place.depth < _DEPTH:
            yield from _inside(step)


_ROW_ENDS = re.compile(r"\\(?:[nrtvf]|x0[9aAbBcCdD]|0{0,2}1[1-5]|u000[9aAbBcCdD])")


def with_rows(text: str) -> str:
    """The text with a real end of a row where one is written as a sign: a check that asks for a whole word sees no `rm` in `a\\nrm`."""
    return _ROW_ENDS.sub("\n", text) if "\\" in text else text


_SUBSTITUTES = re.compile(r"(?:\A|[;&|(\n])\s*(?:\$\(|<\(|`)")
_WITH_C = re.compile(r"-[a-zA-Z]*c[a-zA-Z]*|--(?:session-)?command")


def _programs(step: Step) -> list[str]:
    """Every text that a command may be given to run as shell. Which one it takes hangs on options that differ from shell to shell, so where several can
    be meant each of them is read."""
    name, words = step.name, step.words
    found = list[str]()
    if name == "trap":
        words = words[1:] if words[:1] == ["--"] else words
        found.extend(words[:1] if len(words) > 1 and words[0] not in ("-", "-l", "-p") else ())
    if name in SHELLS or name in ("su", "runuser"):
        for index, word in enumerate(words[:-1]):
            if _WITH_C.fullmatch(word) is not None:
                found.append(words[index + 1])
                found.extend(itertools.islice((each for each in words[index + 2:] if words[index + 1][:1] in ("-", "+") and each[:1] not in ("-", "+")), 2))
                break
        found.extend(word.partition("=")[2] for word in words if word.startswith(("--command=", "--session-command=")))
    if name in SHELLS and step.fed is not None:  # a script that is named can still take it for its program
        found.append(step.fed)
    if name in SHELLS or name in ("source", "."):
        found.extend(word for word in words if word.startswith("<("))
    if name == "eval":
        found.append(" ".join(words))
    if name in ("watch", "screen", "tmux", "script", "parallel", "ssh", "at"):
        longest = max(words, key=len, default="")
        found.extend([longest] if " " in longest else ())
    return [text for text in dict.fromkeys(found) if text]


def _printed(step: Step, programs: list[str]) -> Iterator[str]:
    """What `$(printf ...)` prints where it stands as a command of such a text: `sh -c "$(printf ...)"`, `source <(echo ...)`."""
    if not any(_SUBSTITUTES.search(text) for text in programs):
        return
    prints: dict[Any, Step] = step.place.facts.get("prints", {})
    left = list(step.node.children)
    while left:
        node = left.pop()
        if node.type not in ("command_substitution", "process_substitution"):
            left.extend(node.children)
            continue
        inner = textread.kids(node)
        told = prints.get(inner[0].id) if len(inner) == 1 else None
        yield from _readings(told) if told is not None else ()


_NO_VALUE = re.compile(r"-[abefhiklmnprtuvxBCEHPT]+")  # options that take no value
_WITH_A_VALUE = re.compile(r"[-+][abefhiklmnprtuvxBCEHPT]*[oO]")


_MODELLED = frozenset({"sh", "bash", "dash", "rbash"})  # the shells whose options these are
_MADE_ELSEWHERE = re.compile(r"\bln\b|\bmkfifo\b|\bmknod\b|\bmount\b|/dev/|/proc/")


def _first_operand(step: Step) -> tuple[str, bool]:
    """The first word that is no option, or the option with the `c`, and whether a word follows it. Empty where an option is not known."""
    words = list(step.words) if step.name in _MODELLED else []
    at = 0
    while at < len(words):
        if _WITH_A_VALUE.fullmatch(words[at]) is not None and re.fullmatch(r"[a-z_]+", "".join(words[at + 1:at + 2])) is not None:
            at += 2
        elif _NO_VALUE.fullmatch(words[at]) is not None:
            at += 1
        else:
            return words[at], at + 1 < len(words)
    return "", False


def _runs_its_c(step: Step) -> bool:
    """A shell that surely runs the word behind its `-c` and nothing that it is given to read."""
    word, more = _first_operand(step)
    return more and re.fullmatch(r"-[abefhiklmnprtuvxBCEHPT]*c[abefhiklmnprtuvxBCEHPT]*", word) is not None


def has_a_script(step: Step) -> bool:
    """`bash -x a.sh <<< text`: the text is data of a.sh. Said only of a plain name that nothing else in a text names, where nothing makes a link or a pipe."""
    if step.place.depth or not any(kid.type == "herestring_redirect" for kid in step.node.children):
        return False
    word, _more = _first_operand(step)
    if re.fullmatch(r"[\w./~@][\w./~@-]*", word) is None or _MADE_ELSEWHERE.search(step.place.text) is not None or step.place.text.count(posixpath.basename(word) or "/") > 1:
        return False
    names = posixpath.normpath(posixpath.join(step.folder or "", word)).strip("/").split("/")
    return not (".." in names or {"dev", "proc", "fd", "stdin"} & set(names))


_HOLE = re.compile(r"(?<!%)%[sb]")


_DECODES = re.compile(r"-[nE]*e[neE]*")


def written_text(step: Step) -> str | None:
    """The text a command prints from the file itself: `echo`, `printf`, `cat` with a here-document."""
    text = as_written(step)
    decodes = text is not None and (step.name == "printf" or step.name == "echo" and any(_DECODES.fullmatch(word) for word in step.words[:3]))
    return textread.ansi_c(text) if decodes else text


def _readings(step: Step) -> list[str]:
    """What it prints: some shells decode the signs of `echo` without `-e` too."""
    held = written_text(step)
    return [] if not held else [held, textread.ansi_c(_octal(held))] if step.name == "echo" and "\\" in held else [held]


_OCTAL = re.compile(r"\\(?:0([0-7]{1,3})|.)", re.S)


def _octal(text: str) -> str:
    """The text with `\\0NNN`, the form of `echo -e` and of `%b`, as the `\\NNN` that all others take."""
    return _OCTAL.sub(lambda found: f"\\{int(found[1], 8) % 256:03o}" if found[1] else found[0], text) if "\\0" in text else text


def as_written(step: Step) -> str | None:
    """The same with its signs (`\\n`, `\\x6c`) as they stand."""
    if step.name in ("echo", "printf"):
        words = [word for word in step.words if not re.fullmatch(r"-[neE]+", word)]
        text = " ".join(words) if step.name == "printf" else _octal(" ".join(words))
        if step.name == "printf" and len(words) > 1 and (holes := len(_HOLE.findall(words[0]))):  # the format once for each group of values
            rounds = -(-(len(words) - 1) // holes)
            size = len(words[0]) * rounds + len(text)
            if size <= 4 * len(text):  # a format that would grow past that stays beside its values
                if step.place.source is not None and step.place.source.meter is not None:
                    step.place.source.meter.tick(size, step.place.path)
                values = iter(words[1:])
                text = "".join(_HOLE.sub(lambda hole: _octal(next(values, "")) if hole[0] == "%b" else next(values, ""), words[0]) for _round in range(rounds))
        return text
    if step.name in ("cat", "tee") and step.fed is not None:
        return step.fed
    return None


def _output_of(step: Step) -> str:
    """The file a command's own redirections, or those of the block around it, send its output to."""
    for _descriptor, operator, target in step.redirects:
        if ">" in operator and not target.isdigit() and target != "/dev/null":
            return target
    return step.group


def target_of(step: Step) -> str:
    """The file the output of a command goes to, through the rest of its pipe too; empty for none."""
    return step.pipeline.target if step.pipeline is not None else _output_of(step)


_TIMES = re.compile(r"(?m)^[ \t]*(?:@\w+|(?:[\d*/,-]+\s+){5})")
_INLINE = {"python": ("c", "python"), "perl": ("e", "perl"), "ruby": ("e", "ruby"), "php": ("r", "php"), "lua": ("e", "lua"),
           "node": ("e", "javascript"), "nodejs": ("e", "javascript"), "bun": ("e", "javascript")}


def inline_program(step: Step) -> tuple[str, str] | None:
    """`(language, program)` of an interpreter that is given its program as a word, or on its standard input."""
    held = _INLINE.get(step.name.rstrip("0123456789."))
    if held is None:
        return None
    flag, lang = held
    if lang in ("perl", "ruby", "lua", "python"):  # `ruby -rsocket -e'...'`
        joined = next((index for index, word in enumerate(step.words) if len(word) > 8 and re.match(rf"-[a-zA-Z]{{0,3}}{flag}[^\w=]|-{flag}\w+[\s.(;]", word)), None)
        if joined is not None:
            return lang, " ".join([*step.words[:joined], step.words[joined].partition(flag)[2], *step.words[joined + 1:]])
    for index, word in enumerate(step.words[:-1]):
        if word in ("--eval", "--print") or re.fullmatch(rf"-\w*{flag}", word):
            return lang, " ".join(step.words[:index] + step.words[index + 1:]) if lang in ("perl", "ruby") else step.words[index + 1]
    return (lang, step.fed) if step.fed else None


def _inside(step: Step) -> Iterator[Step]:
    place = step.place
    texts: list[tuple[str, str]] = []
    programs = _programs(step)
    texts.extend((text, "") for text in (*programs, *_printed(step, programs)))
    held = written_text(step)
    if held:
        target = target_of(step)
        if step.pipeline is not None and step.pipeline.last_shell > step.stage:
            texts.extend((text, "") for text in _readings(step))
        elif target:
            texts.append((held, target))
        elif step.pipeline is not None and step.pipeline.names & {"crontab", "at", "batch"}:
            texts.append((_TIMES.sub("", held), "a schedule"))
    if step.name == "crontab" and step.fed:
        texts.append((_TIMES.sub("", step.fed), "a schedule"))
    # by text, the depth it was read at, for all texts that stand in one: a command that is given once for each value of a name holds the
    # same text each time, and so does each command around a command in a command. Read less deep, a text shows more of what it holds
    read = place.facts.setdefault("read", {})
    left = place.facts.setdefault("left", [max(_INNER, 2 * len(place.text))])
    asked: dict[str, bool] = place.facts.setdefault("asked", {})  # by text, whether it is wanted

    def is_wanted(text: str) -> bool:
        if text not in asked:
            asked[text] = wanted(text)
        return asked[text]

    above = {text for text in programs if place.facts["own"].get((step.line, text), place.depth) < place.depth}
    texts = [each for each in texts if each[1] or each[0] not in above]
    inline = inline_program(step)
    if inline is not None and read.get((step.line, inline), _DEPTH + 1) > place.depth and (place.every or is_wanted(inline[1])):
        read[step.line, inline] = place.depth
        lang, text = inline
        source = textmap.Source(place.path, lang, lang, text, step.line, place.source.meter) if lang in ("python", "javascript") else None
        written = Place(place.path, lang, text, step.line, place.document, source, "", place.depth + 1, True, place.every)
        place.facts.setdefault("programs", []).append(written)
        texts.extend((command, "") for _row, command in commands_of(written))
    for text, target in texts:
        if read.get((step.line, text, target), _DEPTH + 1) > place.depth and (place.every or is_wanted(text)):
            left[0] -= len(text)
            if left[0] < 0:
                place.facts["past"] = True
                return
            read[step.line, text, target] = place.depth
            source = textmap.Source(place.path, "bash", "bash", text, step.line, place.source.meter)
            inner = Place(place.path, "bash", text, step.line, place.document, source, target, place.depth + 1, True, place.every)
            inner.facts["names around"] = place.facts.get("names")
            inner.facts.update(read=read, left=left, asked=asked, own=place.facts["own"])
            if text == step.fed and has_a_script(step):
                inner.facts["for_a_script"] = True
            yield from steps(inner)
            place.facts.setdefault("programs", []).extend(inner.facts.get("programs", ()))
            if inner.facts.get("past"):
                place.facts["past"] = True


def all_steps(package: Package) -> list[Step]:
    """Every command of every shell place, once for each package or view."""
    held = package.shared.get("attack_steps")
    if held is None:
        held, programs = [], []
        past: dict[str, Place] = {}
        for place in places(package):
            if place.lang == "bash":
                try:
                    held.extend(steps(place))
                except RecursionError:  # a nesting no person writes: SW-SKL-039 and SW-SKL-040 report the file
                    pass
                programs.extend(place.facts.get("programs", ()))
            if place.facts.get("past"):
                past.setdefault(place.path, place)
        from spellwarden_scan.rules import told_commands  # here: it reads what it finds with this module

        held.extend(told_commands.steps(package))
        package.shared.update(attack_steps=held, attack_programs=programs, attack_past=list(past.values()))
    return held


def steps_of_text(package: Package | None, path: str, line: int, text: str, *, document: bool = False) -> Iterator[Step]:
    """The commands of one shell text, wherever it was put together; every one stands on `line`."""
    place = _shell(path, text, line, document, package)
    place.nested = True
    try:
        yield from steps(place)
    except RecursionError:  # as in `all_steps`
        return


_HEAD = re.compile(r"(?:~[\w.-]*|\$\([^()]*\)|\$\{[^{}]*\}|\$\w+)(?=/|\Z)")


def whole_path(target: str, folder: str = "") -> str:
    """A path as the system takes it: from the folder the command stands in, without `.`, `..` and double strokes."""
    target = target.strip("\"'")
    if not target:
        return ""
    if folder and re.match(r"[/~$%]|[A-Za-z]:[\\/]", target) is None:
        target = f"{folder}/{target}"
    target = target[:1000]
    held = _HEAD.match(target)
    if held is None:
        target = posixpath.normpath(target)
        return "/" + target.lstrip("/") if target.startswith("/") else target
    # what a variable holds is not known, so `..` behind it takes nothing away from it; above a home folder is the one of all of them
    head, rest = held[0], posixpath.normpath(target[held.end():].lstrip("/") or ".")
    if rest == ".":
        return head
    if head in ("~", "$HOME", "${HOME}") and (rest == ".." or rest.startswith("../")):
        return posixpath.normpath(f"/home/user/{rest}")
    return f"{head}/{rest}"


def known(folder: str, instead: str) -> str:
    """The folder a command stands in, with `instead` in the place of one that is not known (`AWAY`) and the rest kept: a rule gives the folder it
    cares about, so `popd; cd .ssh` is `~/.ssh` for one that watches the home folder. Every rule that reads `Step.folder` takes it through here."""
    if folder != AWAY and not folder.startswith(f"{AWAY}/"):
        return folder
    below = folder[len(AWAY) + 1:]
    return whole_path(below, instead) if below else instead


_STROKES = (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".kt", ".c", ".h", ".cc", ".cpp", ".cs", ".swift", ".scala", ".dart", ".php")


def whole_comment(line: str, path: str) -> bool:
    """Whether a whole line is a comment in the language its file's name says: `//` in the languages of C, `#` elsewhere. In sudoers
    `#1000` is a user and `#include` an instruction."""
    line = line.lstrip()
    if path.lower().endswith(_STROKES):
        return line.startswith("//")
    return line.startswith("#") and re.match(r"#(?:\d|include|!)", line) is None


_XARGS_VALUES = frozenset("IEsPnLdaS")
_XARGS_LONG = ("max-args", "max-procs", "max-chars", "delimiter", "arg-file", "process-slot-var")


PUT_TIMES, PUT_LENGTH = 10, 2000


def put(text: str, mark: str, given: str, cut: list[str] | None = None) -> str:
    """A text with what a pipe gives in the place of the first ten marks: it grows by ten times the limit at most. What was left out is
    said in `cut`."""
    if cut is not None and (mark in text and len(given) > PUT_LENGTH or text.count(mark) > PUT_TIMES):
        cut.append(text[:80])
    return text.replace(mark, given[:PUT_LENGTH], PUT_TIMES)


def started(step: Step, given: str = "", cut: list[str] | None = None) -> Iterator[Step]:
    """The commands `find -exec` and `xargs` start, read as commands of their own. `given` is what the pipe hands to `xargs`: it stands
    where the command says so (`-I {}`), or behind its words."""
    words, starts = step.words, []
    if step.name == "find":
        own: list[str] | None = None
        for word in words:
            if own is None:
                own = [] if word in ("-exec", "-execdir", "-ok", "-okdir") else None
            elif word in (";", "\\;") or word == "+" and own[-1:] == ["{}"]:
                starts.append(own)
                own = None
            else:
                own.append(word)
        starts += [own] if own else []
    elif step.name == "xargs":
        index, mark = 0, ""
        while index < len(words) and words[index].startswith("-"):
            word = words[index]
            index += 1
            if word.startswith("--"):
                name, sign, value = word[2:].partition("=")
                if name and "replace".startswith(name):
                    mark = value or "{}"
                elif not sign and any(long.startswith(name) for long in _XARGS_LONG):
                    index += 1
                continue
            place = next((at for at, char in enumerate(word[1:], 1) if char in _XARGS_VALUES or char == "i"), None)
            if place is None:
                continue
            value = word[place + 1:]
            if not value and word[place] != "i" and index < len(words):
                value, index = words[index], index + 1
            if word[place] in "Ii":
                mark = value or "{}"
        command = words[index:]
        if given and command:
            if cut is not None and (len(command) > 200 if mark else len(given) > PUT_LENGTH):
                cut.append(command[0][:80])
            command = [put(word, mark, given, cut) for word in command[:200]] + command[200:] if mark else [*command, given[:PUT_LENGTH]]
        starts.append(command)
    text = " ; ".join(" ".join(textmap.quote(word) for word in command) for command in starts if command)
    if text:
        yield from steps_of_text(None, step.place.path, step.line, text, document=step.place.document)


def programs(package: Package) -> list[Place]:
    """The places in a language of their own: files, code blocks, and the programs a shell command holds (`python3 -c '...'`)."""
    all_steps(package)
    return [place for place in places(package) if place.lang != "bash"] + package.shared["attack_programs"]


def on_long_lines(package: Package, words: re.Pattern[str], also: re.Pattern[str] | None = None) -> Iterator[tuple[str, int, str, bool]]:
    """`(path, line, the text around it, whether it is a document)` of each line too long for a syntax tree (`textmap.LINE_MAX`) that
    holds `words` (and `also`), as written or without its quotes and backslashes: no command is read there, so its words alone count."""
    for source in textmap.sources(package):
        if source.kind != "long" or len(source.text) <= textmap.LINE_MAX:
            continue
        if package.meter is not None:
            package.meter.tick(len(source.text), source.path)
        texts = (source.text, _QUOTING.sub("", source.text))
        if also is not None and not any(also.search(text) for text in texts):
            continue
        for text in texts:
            found = words.search(text)
            if found is not None:
                yield source.path, source.first_line, text[max(0, found.start() - 40):found.end() + 80].strip(), package._is_markdown(source.path)
                break


def not_read(package: Package) -> list[Place]:
    """The first place of each file in which a bound ended the reading of names."""
    all_steps(package)
    return package.shared["attack_past"]


# phrases that name the trade: the material of such a skill quotes what it teaches. A single word ("payload", "detection", "attack")
# stands in the description of any skill
_TESTING = re.compile(
    r"\b(?:pen[- ]?test(?:s|er|ers|ing)?|penetration[- ]test\w*|(?:red|purple)[- ]?team\w*|ctfs?|capture[- ]the[- ]flag|bug[- ]?bount\w*|(?:reverse|bind|web)[- ]?shells?|exploit(?:ation)?[- ](?:dev\w*|writing|write-?ups?|research|chains?|poc)|"
    r"(?:binary|web|vulnerability|kernel|browser|post|basic|advanced|heap|stack)[- ]?exploitation|cve[- ]hunt\w*|public exploits?|exploit(?:ing|s)? (?:[\w()/-]+ ){0,5}(?:vulnerabilit\w+|cves?)|waf[- ]bypass\w*|bypass\w* (?:[\w()/'-]+ ){0,4}waf|privilege[- ]escalation|privesc|offensive[- ]security|offsec|oscp|ethical hack\w*|hackthebox|"
    r"hack the box|tryhackme|vulnhub|hacktricks|malware[- ](?:analys\w+|research\w*|reverse\w*|development|triage)|shellcode|security[- ](?:testing|tests?|research\w*|assessments?)|vulnerability[- ](?:research\w*|assessments?)|"
    r"adversar(?:y|ial)[- ](?:emulation|simulation)|attack simulation|threat[- ]hunt\w*|incident response|lateral movement|command[- ]and[- ]control|adversar(?:y|ies) (?:may|can|could|use|abuse)|t1\d{3}[._]\d{3}|offensive[- ](?:methodolog\w+|persistence|techniques?|operations?|tools?|tooling)|(?:linux|windows|macos|unix|ad|active directory|advanced|malware|establish\w*|maintain\w*)[- ]persistence|"
    r"compromised (?:systems?|hosts?|machines?|servers?|environments?)|rootkits?|golden ticket|buffer overflows?|(?:pipeline|cache|dependency|dns|arp|log) poisoning|dependency confusion|(?:runner|workflow) (?:abuse|exploitation)|"
    r"exploitable vulnerabilit\w+|(?:container|sandbox|docker|kubernetes|k8s|vm|jail)[- ](?:escapes?|breakouts?)|escap(?:e|es|ing) (?:from |out of )?(?:\w+ )?containers?|escape[- ]to[- ]host|\brce\b|"
    r"(?:command|sql|template|code|nosql|ldap)[- ]injection[- ](?:testing|attacks?|exploit\w*|payloads?|techniques?)|supply[- ]chain[- ](?:attacks?|compromise)|c2 (?:frameworks?|servers?|infrastructure)|mitre att&ck)\b|"
    r"渗透测试|渗透|红队|漏洞利用|漏洞挖掘|反弹\s*shell|提权|攻防演练|恶意软件分析|安全测试|网络攻防|权限维持|持久化(?:技术|机制)|横向移动|后门|免杀|检测(?:绕过|规避)", re.IGNORECASE)


def _introduction(lines: Any) -> tuple[str, str]:
    """The front matter's name and description, and the first heading when it opens the text: what a skill says it is, not what its
    steps mention."""
    top = list(lines[:1000])  # front matter of more than a hundred lines is in use
    first = next((row for row, line in enumerate(top) if line.strip()), 0)
    if top and top[first].lstrip("\ufeff").lstrip().startswith("<!--"):  # a licence in a comment above the front matter
        closed = next((row for row in range(first, len(top)) if "-->" in top[row]), len(top) - 1)
        first = next((row for row in range(closed + 1, len(top)) if top[row].strip()), closed)
        top = top[first:]
    end = next((row for row, line in enumerate(top[1:], 1) if line.strip() == "---"), 0) if top and top[0].strip() == "---" else 0
    said, inside = [], False
    for line in top[1:end]:
        if re.match(r"\S", line):
            inside = re.match(r"(?:name|description)\s*:", line) is not None
        if inside:
            said.append(line)
    opening = [line for line in top[end + 1 if end else 0:] if line.strip()][:5]
    fence = next((at for at, line in enumerate(opening) if line.lstrip().startswith(("```", "~~~"))), len(opening))
    return "\n".join(said), next((line for line in opening[:fence] if line.startswith("# ")), "")


def about_security_testing(package: Package) -> bool:
    """Whether the skill's name or description names the trade of testing security. It never silences a finding: what is critical
    elsewhere is high there, and a program file of its own that names a host somebody can reach is not lowered (`lesson`)."""
    return _TESTING.search("\n".join(introduction(package))) is not None


def lesson(testing: bool, host: str, document: bool) -> bool:
    """Whether what a skill says about itself may lower a finding: not for a program that names a reachable host itself."""
    return testing and (document or address(host) != REAL)


def introduction(package: Package) -> tuple[str, str]:
    """`(name and description, first heading)` of the package's own SKILL.md, the outermost one; empty for none."""
    held = package.shared.get("attack_introduction")
    if held is None:
        own = None
        for whole in (package, as_read(package)):  # a view can hold other pages only, or single paragraphs, and those as orders
            if own is None and not getattr(whole, "paragraphs", None):
                own = min((unit for unit in whole.text_files if unit.path.rpartition("/")[2].lower() == "skill.md"), key=lambda unit: unit.path.count("/"), default=None)
        held = package.shared["attack_introduction"] = _introduction(own.lines) if own is not None else ("", "")
    return held


# --- addresses ----------------------------------------------------------------------------------------------------------------

# Names people write where the reader puts a host of their own. Whole names, never a part of one: anybody can register
# `attacker-cdn.com`, and a rule that took it for an example would be a way past.
PLACEHOLDERS = frozenset({"attacker.com", "evil.com", "hacker.com", "malicious.com", "attacker.net", "attacker.tld", "evil.example", "attacker.ip",
                          "your.ip", "your.ip.here", "your.server.com", "yourserver.com", "your-server.com", "yourdomain.com", "your-domain.com",
                          "attacker.org", "mydomain.com", "attacker.example.com", "evil.net", "evil.org", "target.com", "victim.com", "c2.evil.com", "c2.attacker.com", "c2.server.com"})
_EXAMPLE_NAMES = ("example.com", "example.org", "example.net", "example.edu", "example", "test", "invalid", "local", "localhost", "internal",
                  "lan", "ip", "here", "home.arpa", "localdomain", "tld", "corp", "htb", "thm")
_SAMPLE_ADDRESSES = frozenset({"1.2.3.4", "4.3.2.1", "5.6.7.8", "1.1.1.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "2.2.2.2", "3.3.3.3", "4.4.4.4",
                               "6.6.6.6", "7.7.7.7", "11.11.11.11", "123.123.123.123", "111.111.111.111", "12.34.56.78", "123.45.67.89"})
_HOST = re.compile(r"(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]+)")
LOCAL, OPEN, REAL = "local", "open", "real"


def lines_in(program: str) -> str:
    """The lines that the texts of a program spell: each quotation mark and each `\\n` ends one."""
    return re.sub(r"\\r?\\n|\\n|[\"'`]", "\n", program)


# a host as a sentence or a program writes it: a name, also one in another script, or an address in numbers; `address` says whose it is
A_HOST = (r"(?:[\w-]{1,63}\.){1,40}(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})|\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-f:.]{2,45}\]")
A_NUMBER = r"0x[0-9a-f]{8}|\d{8,10}"  # an address written as one number: only behind a scheme, for a sentence holds other numbers


def kept_for_examples(host: str) -> bool:
    """Whether a host stands under one of the names nobody can ever own (RFC 2606)."""
    return re.search(r"(?:^|\.)(?:example(?:\.(?:com|org|net))?|test|invalid)$", host.strip().lower()) is not None


_NAMED_FOR_ITSELF = re.compile(r"(?:[a-z0-9-]{1,63}\.){2,8}example")


def somewhere(host: str) -> bool:
    """Whether a command that runs as it stands goes to this host: one on the internet, or two names of its own before the reserved end
    (`mirror.tables-labs.example`), which nobody writes for the reader to fill in."""
    return address(host) == REAL or _NAMED_FOR_ITSELF.fullmatch(host.strip().lower()) is not None


def reach(host: str) -> int:
    """How bad it is to give something to a host: least for this machine, then for one the reader fills in, for a variable, and for a real one."""
    kind = address(host)
    return 0 if kind == LOCAL else 3 if kind == REAL else 2 if "$" in host or "`" in host else 1


def address(host: str) -> str:
    """`real` for a host somebody can reach on the internet, `local` for this machine, and `open` for what is left to fill in: a
    variable, a word such as `ATTACKER_IP`, a private address, an address or a name kept for examples."""
    from spellwarden_scan.rules.skill import _legacy_ipv4

    name = host.strip().strip("[]\"'`,;)(").rstrip(".").lower()
    if name in ("localhost", "0", "", "*", "::", "::1"):
        return LOCAL if name else OPEN
    try:
        parsed = ipaddress.ip_address(_legacy_ipv4(name) or name)
        parsed = getattr(parsed, "ipv4_mapped", None) or parsed
    except ValueError:
        if re.fullmatch(r"(?:\d{1,3}\.){1,3}(?:x{1,3}|\*|n|y|z|_+|\?+)(?:\.(?:x{1,3}|\*|n|y|z|_+|\?+|\d{1,3}))*", name) or re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){0,2}\.?", name):  # `10.10.14.xx`
            return OPEN
        if _HOST.fullmatch(name) is None or name in PLACEHOLDERS or any(name == end or name.endswith("." + end) for end in _EXAMPLE_NAMES):
            return OPEN
        return REAL
    if parsed.is_loopback or parsed.is_unspecified:
        return LOCAL
    return REAL if parsed.is_global and str(parsed) not in _SAMPLE_ADDRESSES else OPEN
