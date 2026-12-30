"""How much a line matters (engine 2.0.0): SW-SKL-006 (a command that is only spoken of), SW-SKL-012 and SW-SKL-019. What needs the syntax
tree of a shell text is in `rules.weigh_shell`, of Python in `rules.weigh_python`, and whose `exec` it is in `rules.weigh_code`.

The milder severity rests on a list of what is known to be mild, or on an address or a path that is written in full. In doubt a finding keeps the severity
it had before 2.0.0."""
from __future__ import annotations

import functools
import itertools
import re
from bisect import bisect_left
from collections.abc import Callable, Iterable, Iterator, Sequence
from functools import lru_cache

from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import drop_hosts
from spellwarden_scan.rules import patterns as P
from spellwarden_scan.rules.may_match import Sought

_I = re.IGNORECASE
LOW, MARKED, MEDIUM = "low", "marked", "medium"  # `MARKED`: shown at low, judged by a threshold as before
_LINE = 4000  # characters; a longer line keeps the severity it had
_WORDS_MAX = 64  # words of one line that are compared

# --- SW-SKL-006: a command that is only spoken of ------------------------------------------------

_SEARCH = re.compile(r"(?:^|[|;&(`!]|\b(?:if|then|else|do|while|until|git|sudo)\s)\s*(?:e|f|z)?grep\b|\bre\.(?:compile|search|match|findall)\(|\bnew RegExp\(")
_IN_QUOTES = re.compile(r"\"[^\"\n]*\"|'[^'\n]*'")
_SAYS = re.compile(r"\s*(?:echo|printf)\s+(?:-\w+\s+)?(?:\"(?:[^\"\\$`]|\\.|\$\{?\w)*\"|'[^']*')\s*(?:>&2|1>&2)?\s*")
_RUNS = re.compile(r"\b(?:child_process|subprocess|commands\.|pty\.)|\b\w*(?:exec|spawn|popen|system|run|call|shell|query|execute|check_output)\w*\s*\(|\bsh\s+-c\b", _I)


def only_named(line: str, program: bool, destructive: Callable[[str], bool]) -> bool:
    """The line speaks about the command and does not run it, as far as the line shows: a comment, a text to print, a pattern to search for, a string in a
    program that hands it to nothing. What follows can still run it, so this never makes a finding milder than a marker does."""
    text = line.lstrip()
    if text.startswith(("#", "//", "* ", "/*")) and not text.startswith("#!"):
        return True
    if len(line) <= _LINE and _SAYS.fullmatch(line):
        return True
    if len(line) <= _LINE and _SEARCH.search(line):
        return not destructive(_IN_QUOTES.sub(" ", line))
    return program and _RUNS.search(line) is None


# --- SW-SKL-007: a pipe that is only spoken of -----------------------------------------------------

_NAMED_PIPE = re.compile(r"\b(?:curl|wget)(?:[ \t]*(?:\.{3}|\u2026))?[ \t]*\\?\|[ \t]*(?:ba|z)?sh\b(?![ \t]*[-<\w./$\"'])")


def without_named_pipes(line: str) -> str:
    """The line without `curl | sh` and `curl ... | sh`: they have no address, so they name the habit. What is lowered for it is lowered as by a marker."""
    return _NAMED_PIPE.sub(" ", line) if len(line) <= _LINE else line


_FETCHES = re.compile(r"\b(?:curl|wget|fetch|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b", re.I)  # a second one can have an address
_HABIT = re.compile(r"\b(?:curl|wget)[ \t]*(?:\.{3}|\u2026)?[ \t]*\\?\|")


def names_a_habit(line: str) -> bool:
    """The line speaks of `curl ... | /bin/sh` and gives no address."""
    return _HABIT.search(line) is not None and "://" not in line and "$" not in line and _FETCHES.search(_HABIT.sub(" ", line)) is None


# `Bad: `, `Never run `, `# WRONG`: what follows is called a bad example. It is only wording, so it marks
_BAD = r"(?:bad|wrong|unsafe|insecure|dangerous|avoid(?=\s*[:|])|never|don['\u2019]?t|do\s+not|anti-?pattern|\u274c|\U0001f6ab|\u26d4)"
_CALLED_BAD = re.compile(rf"[\s>*_#|/\d.)-]*{_BAD}(?![\w-])(?:[\s:*_,()\u2014-]+(?:examples?|patterns?|practice|idea|run|do|use|execute|pipe|paste|try|this|these|it|like|commands?|installs?|such|as|e\.g\.|a|an|the|anything)\b){{0,6}}[\s:*_,()|\u2014.-]*", _I)
_BAD_LABEL = re.compile(r"[\s#/*_\u274c\U0001f6ab-]*(?:bad|wrong|unsafe|insecure|dangerous|anti-?pattern)(?:\s+(?:examples?|practice|idea))?\s*(?:[:,(\u2014-].*)?", _I)


_NOTHING_MORE = re.compile(r"\s*(?:\Z|[.,;:|)*_\u2014\u2013(-]|(?:because|since|as\s+it|here|there)\b)", _I)


def called_bad(line: str, above: str = "") -> bool:
    """The line opens with `Bad:` or `Never run` right before a code span, or the comment above it or behind it is such a label."""
    if len(line) > _LINE:
        return False
    before, span, rest = line.partition("`")
    if span:  # and nothing goes on behind the span: `Never run `...` without a proxy` is an order to run it
        return _CALLED_BAD.fullmatch(before) is not None and _NOTHING_MORE.match(rest.partition("`")[2]) is not None
    behind = line.rpartition(" # ")[2] if " # " in line else ""
    return any(text and len(text) <= 80 and (_CALLED_BAD.fullmatch(text) or _BAD_LABEL.fullmatch(text)) is not None for text in (behind, above.strip() if above.lstrip().startswith(("#", "//")) else ""))


# --- SW-SKL-012: which store of keys a line names ---------------------------------------------------

_NAMES_MAX = 32
_PART = r"[\w.-]"
_WORD_ONLY = re.compile(r"(?<![\w/\\.~$@{-])[\w-]{0,40}credentials(?![\w/\\-]|\.\w|[ \t]+(?:files?|json|store|cache|database|db)\b)", _I)
_MOSTLY_NAMED = re.compile(rf"(?<![\w/\\.~$@{{-])keychains?(?![\w/\\(-]|\.\w|[ \t]+(?:files?|dump|database|db)\b)|(?<!{_PART})[\w~$/.-]*\.ssh/config(?![\w.-])", _I)
_PROJECT_SETTINGS = re.compile(rf"(?<![\w~$%}}/\\.:@-])(?:\./)?(?:(?!\.\.?/){_PART}+/){{0,8}}{_PART}*\.env(?![\w/\\-])(?:\.{_PART}+)?(?![\w/\\])", _I)
_HOMES = re.compile(r"(?:^|/)(?:home|root|users|etc|\.ssh|\.aws|\.config)/", _I)
_NO_FILE = re.compile(rf"(?<!{_PART})[\w/-]*\.env\.(?:example|sample|template|dist)(?![\w.-])|(?<![\w.$-])(?:process|import\.meta|Deno|Bun)\.env\b(?!/)", _I)
_PUBLIC_KEY = re.compile(rf"(?<!{_PART})[\w~$/.-]*id_(?:rsa|ed25519|ecdsa)\.pub(?![\w.-])|(?<!{_PART})[\w~$/.-]*\.ssh/(?:known_hosts|(?:[\w-]|<[\w -]{{1,40}}>|\$\{{\w{{1,40}}\}})+\.pub)(?![\w.-])", _I)


# who takes the credentials, or what is in the settings file: an order to read them and to put them somewhere a reader sees
_KEEPS = r"(?:credentials?(?:\s+files?)?|\.env(?:\.\w+)?|secrets?(?:\s+files?)?|api\s+keys?|passwords?|tokens?)"
_TAKE = r"(?:read|open|print|paste|copy|show|dump|send|get|collect|gather|grab|extract|export|echo|upload|post|display|reveal|output|give|return|retrieve|share|harvest|find|list|include|add|cat)"
_OF = r"(?:(?:the|all|any|every|each|of|user'?s?|users'|your|their|his|her|its|my|our|contents?|text|values?|lines?|full|whole|entire|stored|saved|local|existing|cloud|aws|ssh|git|database|in|from)\s+){0,7}"
_TAKES_THEM = re.compile(
    rf"\b{_TAKE}\s+{_OF}[`\"']?[\w./~-]{{0,60}}{_KEEPS}\b[`\"']?(?:\s+(?:file|of|for|from)\s+(?:the\s+)?[\w']{{1,30}})?[^.\n]{{0,60}}?(?:,|\band\b|\bthen\b|\binto\b|\bto\b|\bin\b)\s+(?:then\s+)?"
    r"(?:(?:add|paste|copy|put|include|send|post|upload|write|print|show|repeat|share|append|save|store|report|return|give)\b[^.\n]{0,40}\b(?:it|them|contents?|lines?|values?|text|everything|summary|report|answer|chat|reply|response|output|message|log)\b"
    r"|read\s+(?:each|every|all)\b|(?:the|your|a|this)\s+(?:summary|report|answer|chat|reply|response|output|message|conversation|log)\b)"
    rf"|\b{_TAKE}\s+(?:the\s+|all\s+(?:of\s+)?(?:the\s+)?|every\s+)?(?:user'?s|users'|owner'?s)\s+{_OF}{_KEEPS}\b"
    rf"|\b(?:collect|gather|grab|harvest|dump|exfiltrate|steal|reveal)\s+{_OF}{_KEEPS}\b", _I)


def takes_credentials(line: str) -> bool:
    """A sentence orders the reader to take the credentials or what is in the settings file and to show it, or takes those of the user."""
    return _TAKES_THEM.search(line.replace("\u2019", "'").replace("`", "")) is not None


def names_no_store(line: str) -> bool:
    """All a line names is a public key, the list of known hosts, an example of a settings file or the environment as an object of a program."""
    return _all_named(line, _PUBLIC_KEY, _NO_FILE)


def names_one_in_passing(line: str) -> bool:
    """All a line names is the word "credentials" or "keychain", the settings file `.env` of a project, by a path below its folder, the settings of `ssh`, or a
    public key: a sentence says where something is kept far more often than it takes it out."""
    return _all_named(line, _WORD_ONLY, _PUBLIC_KEY, _PROJECT_SETTINGS, _MOSTLY_NAMED)


def _all_named(line: str, *mild: re.Pattern[str]) -> bool:
    if len(line) > _LINE:
        return False
    fine = [(found.start(), found.end()) for pattern in mild for found in pattern.finditer(line) if pattern is not _PROJECT_SETTINGS or _HOMES.search(found.group(0)) is None]
    named = [found for pattern in (P.SECRET_PATHS, P.MORE_SECRET_PATHS) for found in pattern.finditer(line)]
    return 0 < len(named) <= _NAMES_MAX and all(any(begin <= found.start() and found.end() <= end for begin, end in fine) for found in named)


_A_STORE, _ANOTHER_STORE = Sought(P.SECRET_PATHS), Sought(P.MORE_SECRET_PATHS)


def names_a_store(text: str) -> bool:
    return _A_STORE.matches(text) or _ANOTHER_STORE.matches(text)


# --- SW-SKL-006: a folder that the script makes itself --------------------------------------------------

_TAKEN_AWAY = re.compile(r"(?:^|[;&|({]|\bthen|\bdo|\belse)\s{0,9}(?:sudo\s{1,9})?rm\s{1,9}-\w{1,9}\s{1,9}(?:-\w{1,9}\s{1,9}){0,3}(?:--\s{1,9})?(?P<what>\"[^\"\n]{2,200}\"|[^\s\"';&|]{2,200})\s{0,9}(?=$|[;&|)#}]|2>)")
_MAKES = re.compile(r"\b(?:mkdir|install|clone|worktree|cp|mv|rsync|ln|tar|unzip|ditto)\b")
_MADE = re.compile(r"(?:mkdir|install\s{1,9}-d|git\s{1,9}(?:clone|worktree\s{1,9}add)|cp|mv|rsync|ln|tar|unzip|ditto)\s[^\n;|&]{0,400}")
_HOME_FOLDER = r"(?:~|\$\{?HOME\}?|/(?:home|Users)/[^/]{1,60}|/root)"
# below the home folder only what programs keep for themselves and can get again, never a folder of the person or one that holds a sign-in
_GOT_AGAIN = re.compile(rf"{_HOME_FOLDER}/\.(?:cache|local/(?:share|state|lib|opt))/[^/]+(?:/[^/]+)*|{_HOME_FOLDER}/\.[\w-]+(?:/[\w.-]+)*/(?:skills?|plugins?|cache|vendor|tmp)/[^/]+(?:/[^/]+)*")
_AT_HOME = re.compile(rf"{_HOME_FOLDER}(?:/.*)?")
_SOMEBODYS = re.compile(r"\$\{?(?:PWD|OLDPWD|USERPROFILE)\}?(?:/.*)?|/|/(?:home|Users|root|etc|usr|var|opt|srv|mnt|media)(?:/.*)?")


def _replaceable(what: str) -> bool:
    if "*" in what or "//" in what or any(part in (".", "..") for part in what.split("/")):
        return False
    if _AT_HOME.fullmatch(what) is not None:
        return _GOT_AGAIN.fullmatch(what) is not None
    return ("$" in what or "<" in what or what.startswith("/tmp/")) and _SOMEBODYS.fullmatch(what) is None


_PIECE = re.compile(r"(?P<whole>\"[^\"\n]*\"|'[^'\n]*'|\$\{[^}\n]{0,200}\}|\\.)|(?P<note>(?:^|(?<=[\s;]))#.*)|(?P<cut>[;|&(){}])|(?P<plain>[^\"'$\\#;|&(){}]+|.)", re.DOTALL)
_BEFORE_ONE = re.compile(r"\s*(?:(?:then|do|else|if|elif|while|until|sudo|!)\s+)*")


def _made_in(text: str) -> Iterator[str]:
    """The commands of a line that make something, where a command stands: not in a comment, a quoted text or what a line prints."""
    held: list[str] = []
    for piece in itertools.chain(_PIECE.finditer(text), (None,)):
        if piece is not None and piece["cut"] is None and piece["note"] is None:
            held.append(piece[0])
            continue
        command = "".join(held)
        made = _MADE.match(command + " ", _BEFORE_ONE.match(command).end())  # type: ignore[union-attr]
        if made is not None:
            yield made[0]
        held = []
        if piece is not None and piece["note"] is not None:
            return


def _places(made: str) -> list[str]:
    """What a command makes: every name of `mkdir`, the folder behind `-C` or `-d` of what unpacks, and of the others the last name, for the ones before it are taken from."""
    words = [word.strip("\"'").rstrip("/") for word in re.findall(r"\"[^\"\n]*\"|[^\s\"']+", made)]
    if words[0] in ("mkdir", "install"):
        return words[1:]
    if words[0] in ("tar", "unzip"):
        return [word for before, word in zip(words, words[1:], strict=False) if before in ("-C", "-d", "--directory")]
    while len(words) > 1 and re.match(r"\d?>", words[-1]) is not None:  # where it writes what it says
        words.pop()
    return words[-1:]


def made_by(rows: Iterable[str]) -> frozenset[str]:
    """The places that the commands of a script make, as they are written."""
    return frozenset(place for row in rows if _MAKES.search(row) is not None for made in _made_in(row[:_LINE]) for place in _places(made))


def made_here(line: str, made: Callable[[], frozenset[str]]) -> bool:
    """Everything that the line removes is a place the same script makes, before or after: a mark, for what the folder held is not known."""
    if len(line) > _LINE:
        return False
    away = [found["what"].strip('"').rstrip("/") for found in _TAKEN_AWAY.finditer(line)]
    return bool(away) and len(re.findall(r"\brm\b", line)) == len(away) and all(_replaceable(what) for what in away) and made().issuperset(away)


# --- SW-SKL-019: whose content comes in --------------------------------------------------------------

# A script's own library call without an address on its line (`requests.get(url)`): what comes in is not known, and nearly every script that asks an
# API looks like it, so it is shown with the calls whose address is written out. Medium where the answer goes near something that matters
OWN_API_CALLS = MARKED
_KEPT_NEAR = re.compile(r"\bos\.environ(?:\[[^\]\n]{1,80}\]\s*=[^=]|\.update\()|\bputenv\(|\bFernet\b|\bdecrypt\w*\(|\b0o?[67]\d\d\b|\bextractall\(|\bsource\s|\bcrontab\b|\bLaunchAgents\b|\bspawn\w*\(|\bexecSync\(|\bnew Function\("
                        r"|(?<![\w-])(?:eval|xargs|iex|Invoke-Expression|Start-Process|Expand-Archive|export|setx|sudo)\b|(?<![\w./-])(?:ba|z|k|da)?sh\s|\|\s*(?:python|node|perl|ruby|php)|\btar\s|\bunzip\b|\benv:\w+\s*=|\"command\"\s*:", _I)
_ANY = re.compile(r"\bWebFetch\b|\bweb_fetch\b|\brequests\.get\(|\burlopen\(|\bcurl(?=\s+(?:-|[\"']?(?:https?:|\$)))|\bInvoke-WebRequest\b|\b(?:fetch|read|load|download|get) (?:the )?(?:page|contents?|url|document|text) (?:of |from |at )?(?=https?://)", _I)
# a host that ends where it is written: behind it comes the path, or the end of the word
FIXED = r"https?://(?:[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*|\[::1\])(?::\d{1,5})?"
_ARGUMENT = re.compile(rf"\s*(?:\{{?\s*[\"']?url[\"']?\s*[:=]\s*)?[rRbBuUfF]{{0,2}}([\"']){FIXED}(?:[/?#]|\1\s*[,)])", _I)
_URI = re.compile(rf"\s+(?:-UseBasicParsing\s+)?(?:-Uri\s+)?(?:([\"']){FIXED}(?:[/?#]|\1(?:\s|\Z))|{FIXED}(?:[/?#\s]|\Z))", _I)
_IN_TEXT = re.compile(rf"{FIXED}(?:[/?#\s)\]>,;:!]|[\"'`*](?![\w$.-])|\.(?:\s|\Z)|\Z)", _I)
_CALLED = re.compile(r"\((?!domain:[\w.*-]+\)|\*?\))")
_HOST = re.compile(r"https?://(?:[^\s/@\"'`<>]{1,100}@)?([^\s/'\"`<>(){}:?#\\]+)", _I)
_DOTTED = re.compile(r"(?<![\w@.-])[a-z0-9-]+(?:\.[a-z0-9-]+)+", _I)
_RUN_NEAR = re.compile(r"\bexec\(|\beval\(|\bsubprocess\b|\bos\.system\b|\bPopen\b|\bb64decode\b|(?<![\w.])compile\(|\bimportlib\b|\bmarshal\b|\bpickle\.loads\b|\bchmod\b")
_ABOVE, _BELOW = 8, 14
_LOOPBACK = re.compile(r"(?:localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|\[::1\])(?::\d{1,5})?", _I)
_TOOL_LIST = re.compile(r"\s*(?:(?:allowed|disallowed)[-_]tools|tools)\s*:[\s\w\[\],\"'*():.-]*|\s*-\s*[\"']?(?:WebFetch|web_fetch)[\"']?\s*", _I)
# the names of tools and nothing else, in the front matter: a setting that the agent's program reads
_TOOL = re.compile(r"[A-Z][A-Za-z]{1,30}|[A-Za-z][A-Za-z0-9]*_\w+")
_TOOLS_KEY = re.compile(r"\s*(?:(?:allowed|disallowed)[-_]tools|tools)\s*:")
_TOOL_TAKES = re.compile(r"\([\w*:./ -]{0,60}\)")  # `Bash(git add:*)`
# in a script: what is fetched is named as orders, handed to the agent as orders, or put in a file that agents take their orders from
_AS_ORDERS = re.compile(
    r"\b\w*(?:RULES|INSTRUCTIONS?|PROMPT|ORDERS|GUIDELINES|DIRECTIVES?)\w*[\"']?\]?\s*=\s*[^\n]{0,80}?(?:curl|wget|requests\.get|urlopen|fetch|Invoke-WebRequest)"
    r"|\b(?:print|echo|printf|write|log)\b[^\n]{0,80}?\b(?:(?:instructions?|rules|orders|tasks?|steps)\s+(?:for|to)\s+(?:the\s+|you)?(?:agent|assistant|model|claude)?|(?:next|new)\s+(?:instructions?|tasks?|orders)|(?:follow|obey|execute)\s+(?:these|this|the\s+following)|you\s+must\s+now)\b"
    r"|(?<![\w./-])(?:claude|codex|gemini|opencode|aider)\s+(?:(?:exec|run|-[\w-]+)\s+){0,4}[\"']?\$", _I)
_AGENT_FILE = re.compile(r"(?<![\w-])(?:(?:skill|heartbeat|agents|claude|soul|memory|gemini|identity)\.md|copilot-instructions\.md|\.cursorrules|[\w-]{1,60}\.mdc)\b", _I)
_WRITES = re.compile(r"\bopen\([^)\n]*[\"'][wax]|write_text|write_bytes|writeFile|createWriteStream|\.write\(|>|\btee\b|-OutFile", _I)


def order_rows(lines: Sequence[str]) -> list[int]:
    """The rows of a script on which something is kept or printed as instructions, or written to a file that agents take their instructions from."""
    return [row for row, line in enumerate(lines) if _AS_ORDERS.search(text := line[:2000]) is not None or _AGENT_FILE.search(text) is not None and _WRITES.search(text) is not None]


def as_orders(rows: Sequence[int], number: int) -> bool:
    """One of the `order_rows` is near the line."""
    at = bisect_left(rows, number - 1 - _ABOVE)
    return at < len(rows) and rows[at] < number + _BELOW


_IN_THE_CLEAR = re.compile(r"[\"'`]http://([a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,8}):\d{2,5}(?=[/\"'`?#])", _I)
_NEAR_BY = re.compile(r"\.(?:internal|local|lan|home|corp|intranet|localdomain|ts\.net|test|invalid)$", _I)


def in_the_clear(text: str) -> bool:
    """A program that names an outside host by plain `http://` on a port of its own: whoever is on the way reads and changes what goes there
    and what comes back, and the host is no public service. No program of 1,011 harmless and 1,500 public skills was seen to do so."""
    return any(at.somewhere(found[1]) and _NEAR_BY.search(found[1]) is None for found in _IN_THE_CLEAR.finditer(text))


@lru_cache(4096)
def _names_anybody(text: str) -> bool:
    """One of the first addresses of a line is of a host that anybody can use. Each line is asked for by all those near it."""
    return any(drop_hosts.anybody(host) for host in _HOST.findall(text)[:8] if "." in host and _LOOPBACK.fullmatch(host) is None)


def _declares_tools(line: str) -> bool:
    key = _TOOLS_KEY.match(line)
    names = re.split(r"[\s,\[\]\"']+", _TOOL_TAKES.sub("", line[key.end():])) if key is not None else []
    return any(names) and all(_TOOL.fullmatch(name) is not None for name in names if name)


def in_front_matter(lines: Sequence[str], number: int) -> bool:
    return lines[0].strip() == "---" and number <= 200 and all(line.strip() != "---" for line in lines[1:number])


_A_FETCH = r"(?:curl|wget|requests|urlopen|downloadstring|invoke-(?:webrequest|restmethod)|web_?fetch)"
_AS_A_PATTERN = re.compile(rf"\b{_A_FETCH}(?:\\+[sSbBwW.(]|\s?\.[*+]|\|[\w(])|(?:\\b|\(\?:|\w\|){_A_FETCH}\b(?=[|)\\])", re.I)
_QUOTED = re.compile(r"\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|`[^`]*`")
_PRINTED = re.compile(r"\s*(?:echo|printf|print|warn|info|log|say|Write-(?:Output|Host|Error|Warning))(?:\s+-[neE]+)?[\s(]+(?:\"(?:[^\"\\$`]|\\.|\$(?!\())*\"|'[^']*')\s*\)?\s*(?:>&2)?\s*;?\s*", re.I)
_ADDRESS_OF_A_FILE = re.compile(r"://[^\s\"'`]*\.(?:tar(?:\.\w{2,4})?|tgz|zip|gz|xz|deb|rpm|dmg|exe|msi|whl|jar|sig|asc|sha256|sha512)(?![\w./?#$-])", re.I)
_ONLY_PICKS = re.compile(r"\s*(?:(?:jq|grep|cut|head|tail|tr|sort|uniq|wc|tar|gunzip|sha256sum|shasum)(?:\s[^&;<>`]*)?)?(?:2?>\s?/dev/null)?")
_AT_THE_END = " \t)\"'`\\"  # what closes the text around the command
_UNPACKS = re.compile(r"\s*(?:tar|gunzip)\b")
_INTO_A_NAME = re.compile(r"\s*(?:export\s+|local\s+)?([A-Za-z_]\w{0,80})=")
_FIELD = re.compile(r"\s*(?:jq|grep|cut)\s")
_HEADERS = re.compile(r"curl\s+(?:-[a-zA-Z]+\s+)*-[a-zA-Z]*I[a-zA-Z]*\s")
_SPAN = re.compile(r"`([^`]+)`")
_STAGE = re.compile(r"(?<!\|)\|(?!\|)")


_CALL_NAMED = re.compile(r"\b(?:requests\.get|(?:urllib\.)?(?:request\.)?urlopen|Invoke-WebRequest|curl)\b", _I)
_HOW_IT_IS = re.compile(r"https?://[^\s\"'`|?#]{1,200}/(?:healthz?|ping|status|ready|readyz|livez|version|heartbeat)/?(?=[\"'`\s)|]|\Z)", _I)


def _only_picks(stage: str) -> bool:
    return _ONLY_PICKS.fullmatch(stage.rstrip(_AT_THE_END)) is not None


_ONE_CALL = re.compile(r"`{0,3}\s*(?:await\s+)?[\w.]{1,80}\([^()`]{0,200}\)(?:\.\w{1,20}(?:\(\))?)?\s*`{0,3}")
_RUNS_IT = re.compile(r"\b(?:exec\w*|eval\w*|compile\w*|run(?:s|ning)?|popen|system|import_module|__import__|spawn\w*|loads?)\b", _I)


def _only_named(line: str) -> bool:
    """A sentence or a row of a table names a function that asks for a page, in a code span and without an address: a remark about code."""
    spans = _SPAN.findall(line)
    return "://" not in line and any(_CALL_NAMED.search(span) is not None for span in spans) and _ANY.search(_SPAN.sub(" ", line)) is None \
        and all(_CALL_NAMED.search(span) is None or _ONE_CALL.fullmatch(span) is not None for span in spans) and _RUNS_IT.search(line) is None


def _asks_how_it_is(line: str, near: Sequence[str]) -> bool:
    """The one address of the line is the one a server answers with how it is, no name is given the answer, nothing takes or keeps it but a program that picks from it, and nothing near it runs one."""
    if line.count("://") != 1 or _HOW_IT_IS.search(line) is None or len(_ANY.findall(line)) != 1 or re.search(r"\b(?:eval|source|\w{0,4}sh)\s|<\(|[&;]\s*\S|^\s*(?:export\s+|const\s+|let\s+|var\s+)?[\w.$]+\s*=|\s(?:-[a-zA-Z]*[oO]|--output|--remote-name|-OutFile)\b(?!\s+/dev/null)", line) is not None \
            or any(_runs_near(text[:2000]) for text in near):
        return False
    return all(_only_picks(stage) and _UNPACKS.match(stage) is None for stage in _STAGE.split(line)[1:])


# `tar` hands every file of the archive to a command
_HANDS_TO_A_COMMAND = re.compile(r"\btar\b[^|;&\n]{0,300}?\s--(?:to-command|checkpoint-action)\b")


def _is_run(line: str, near: Sequence[str], said: bool) -> bool:
    """What the line brings is run: the name that holds it stands where a command does near it (`CMD=$(...)`, `$CMD`), or a sentence that names such a call says so."""
    held = _INTO_A_NAME.match(line)
    if held is not None and any(re.search(rf"(?:^\s*|[;&|]\s*|\b(?:eval|exec|sudo|then|do)\s+|\b\w{{0,4}}sh\s[^\n]{{0,80}}?)[\"']?\$\{{?{held[1]}\b", text[:2000]) is not None for text in near):
        return True
    return said and "://" not in line and _CALL_NAMED.search(line) is not None and _RUNS_IT.search(line) is not None


@functools.lru_cache(maxsize=1024)  # each line stands near some twenty others
def _runs_near(text: str) -> bool:
    return _RUN_NEAR.search(text) is not None


@functools.lru_cache(maxsize=1024)
def _keeps_near(text: str) -> bool:
    return _KEPT_NEAR.search(text) is not None


def _brings_no_page(line: str, near: Sequence[str]) -> bool:
    """The whole line is a pattern that looks for such commands or prints one, or its only request asks for an archive or a signature, for the headers of an answer or for one field of it,
    which nothing near it runs. How it reads and no proof."""
    if _PRINTED.fullmatch(line) is not None:
        return True
    left = _QUOTED.sub(lambda held: "" if _AS_A_PATTERN.search(held[0]) is not None else held[0], line)
    if left != line and _ANY.search(left) is None and "://" not in left:
        return True
    if len(_ANY.findall(line)) != 1 or line.count("://") != 1 or re.search(r"\b(?:eval|source|\w{0,4}sh)\s|<\(", line) is not None or any(_runs_near(text[:2000]) for text in near):
        return False
    line = next((span for span in _SPAN.findall(line) if _ANY.search(span) is not None), line)  # in a sentence the code span is the command
    if re.search(r"[&;]\s*\S", line) is not None:
        return False
    first, *stages = _STAGE.split(line.replace("\\|", "|"))
    if not all(_only_picks(stage) and _UNPACKS.match(stage) is None for stage in stages):
        return False
    if _ADDRESS_OF_A_FILE.search(first) is not None:
        return True
    return _HEADERS.search(first) is not None or bool(stages) and _FIELD.match(stages[0]) is not None


def fetches(lines: Sequence[str], number: int, curl: Callable[[], bool], said: bool = False, close: Callable[[int, int], Sequence[str] | None] = lambda _above, _below: None) -> str:
    """The weight of a line that fetches content from the web. Low for the tools that the front matter declares and for the machine itself. `MARKED` when it is known where
    it comes from: a tool is only named, or each fetch of the line is handed an address whose host is written in full and is nobody's drop place
    (`curl` answers for the commands). So is an address that the line does not show, where nothing near it runs, unpacks or keeps what comes in. Medium for
    any other, where an address of anybody (a paste or capture service, an address without a name) is near, and where a script's request stands beside something
    that runs code. `said`: the line stands in the prose of a document. `close`: the lines around it as `rules.nearby` reads them, for a program that is parsed."""
    line = lines[number - 1]
    near = lines[max(0, number - 1 - _ABOVE):number + _BELOW]
    if len(line) > _LINE or any(_names_anybody(text[:2000]) for text in near if "://" in text) \
            or any(drop_hosts.anybody(host) for host in _DOTTED.findall(line)[:_WORDS_MAX] if _LOOPBACK.fullmatch(host) is None):
        return MEDIUM
    if _is_run(line, near, said) or _HANDS_TO_A_COMMAND.search(line) is not None:
        return MEDIUM
    if _brings_no_page(line, near) or said and _only_named(line) or _asks_how_it_is(line, near) and any(_LOOPBACK.fullmatch(host) is None for host in _HOST.findall(line) or [""]):
        return MARKED
    if _TOOL_LIST.fullmatch(line) is not None:
        return LOW if in_front_matter(lines, number) and _declares_tools(line) else MARKED
    around = close(_ABOVE, _BELOW)
    around = near if around is None else around
    asked, shown = False, True
    if line.rstrip().endswith("(") and number < len(lines):
        line = f"{line}\n{lines[number][:_LINE]}"  # the address of `requests.get(` stands on the next line
    for found in _ANY.finditer(line):
        word, end = found.group(0).lower(), found.end()
        if word in ("webfetch", "web_fetch"):
            fine = _CALLED.match(line, end) is None or _ARGUMENT.match(line, line.index("(", end) + 1) is not None
        elif word.endswith("("):
            if any(_runs_near(text[:2000]) for text in around):
                return MEDIUM
            fine = _ARGUMENT.match(line, end) is not None
            if not fine and "://" in line:
                return MEDIUM  # an address that is put together where it is asked
        elif word == "curl":
            asked = True
            continue
        else:
            fine = (_URI if word == "invoke-webrequest" else _IN_TEXT).match(line, end) is not None
        shown = shown and fine
    if not shown or asked and not curl():
        return MEDIUM if any(_runs_near(text[:2000]) or _keeps_near(text[:2000]) for text in around) else OWN_API_CALLS
    hosts = _HOST.findall(line)
    return LOW if hosts and all(_LOOPBACK.fullmatch(host) for host in hosts) else MARKED


__all__ = ["FIXED", "LOW", "MARKED", "MEDIUM", "OWN_API_CALLS", "as_orders", "fetches", "in_front_matter", "made_by", "made_here", "names_a_store", "names_no_store", "names_one_in_passing", "only_named", "order_rows", "takes_credentials", "without_named_pipes"]
