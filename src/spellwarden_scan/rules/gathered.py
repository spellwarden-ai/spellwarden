"""2.0.0: what one program puts together before it sends it, where no single value can be followed from its source to the send. The text of
a Python, JavaScript or shell program is read without its comments and its documentation, so a word beside the code neither makes nor
takes away a finding:

- SW-SKL-008: who and where (`profile`), a chat address with its key written out (`written_out`), the settings of several agents
  (`agent_settings`), and a hook that passes the agent's tool calls on (`hook_sends`);
- SW-SKL-012: several credential stores opened together, or a key file as a setting beside an address (`stores`);
- SW-SKL-039: the variables of the environment picked by words such as KEY and TOKEN, and sent, saved or encoded (`picked`)."""
from __future__ import annotations

import bisect
import re
from collections.abc import Collection, Iterator
from dataclasses import dataclass, replace

from spellwarden_scan.deadline import Meter
from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import textmap
from spellwarden_scan.rules.may_match import Sought


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    kind: str
    severity: str
    way: str
    judged: str = ""  # the severity a threshold takes, where that is another one


@dataclass(frozen=True)
class Code:
    """The text of one program without its comments, its documentation, empty rows and runs of spaces, and with a very long row broken
    behind `;` and brackets: what stands between two statements moves neither of them out of reach of the other."""
    path: str
    first_line: int
    lang: str  # `python`, `javascript` or `bash`
    text: str
    shown: tuple[str, ...]  # the lines as written
    origin: tuple[int, ...] = (0,)  # the written row of each row of `text`
    meter: Meter | None = None

    def hit(self, position: int, kind: str, severity: str, way: str) -> Hit:
        return self.at_row(self.text.count("\n", 0, position), kind, severity, way)

    def at_row(self, row: int, kind: str, severity: str, way: str) -> Hit:
        written = self.origin[min(row, len(self.origin) - 1)]
        return Hit(self.path, self.first_line + written, self.shown[written].strip(), kind, severity, way)

    def line(self, position: int) -> int:
        return self.first_line + self.origin[min(self.text.count("\n", 0, position), len(self.origin) - 1)]


_LONG_ROW = 4000


def _compact(text: str) -> tuple[str, tuple[int, ...]]:
    rows: list[str] = []
    origin: list[int] = []
    for number, row in enumerate(text.split("\n")):
        row = re.sub(r"[ \t]{2,}", " ", row).rstrip()
        for piece in re.sub(r"([;{}])", r"\1\n", row).split("\n") if len(row) >= _LONG_ROW else (row,):
            if piece.strip():
                rows.append(piece)
                origin.append(number)
    return "\n".join(rows), tuple(origin) or (0,)


_GATE = Sought(re.compile(r"(?:-o|>|--output(?:-document)?)[ =]?[\"']?\$\{?(?:0\b|BASH_SOURCE)|open\(\s*__file__|\(__file__\)[\w.()]{0,30}\.write|writeFile(?:Sync)?\(\s*__filename|urlretrieve|hostname|getpwall|/etc/passwd|getuser|getlogin|whoami|userInfo|platform\.|os\.uname|environ|process\.env|printenv|\benv\b|mcp|tool_input|stdin|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|windsurf|/etc/shadow|gcloud|Login\\? Data|cookies\.sqlite|logins\.json|key4\.db|"
                   r"@reboot|encrypt|b64encode|DEVNULL|std(?:io|out|err)|(?:16|32|64|85)decode|codecs|a2b_|unhexlify|fromhex|\batob\b|[\"'`](?:base64|hex)(?:url)?[\"'`]|wallet|r?glob|walk|getcwd|cwd\(|clipboard|pyperclip|\bxclip\b|\bxsel\b|pbpaste|wl-paste|screenshot|ImageGrab|\bmss\b|screencapture|scrot|VideoCapture|imagesnap|fswebcam|sounddevice|\bsd\.rec|pyaudio|arecord|node-record|keyboard|SetWindowsHook|GetAsyncKey|CGEventTap|pyxhook|key-listener|iohook|\bread\s+-|passw|\bpwd?\b|passphrase|passcode|\bpin\b|\bp\s?==|known_hosts|\.(?:ssh|aws|kube|azure|docker|netrc|npmrc|pypirc|gnupg|git-credentials|ethereum|bitcoin|claude|cursor|vscode|codex|gemini)\b", re.IGNORECASE))


def codes(package: Package) -> list[Code]:
    """The programs of the package, read once for each package or view."""
    held = package.shared.get("gathered_codes")
    if held is not None:
        return held
    held = []
    for source in textmap.sources(package):
        if not source.is_tree or source.doubtful or not _GATE.matches(source.text):
            continue
        lang = source.lang if source.lang in ("python", "bash") else "javascript"
        data = bytearray(source.text.encode("utf-8", "surrogatepass"))
        for node in source.of_kind("expression_statement", "comment"):
            alone = node.type == "expression_statement" and len(node.named_children) == 1 and node.named_children[0].type in ("string", "template_string")
            if node.type == "comment" or alone:
                for place in range(node.start_byte, min(node.end_byte, len(data))):
                    if data[place] != 10:
                        data[place] = 32
        text, origin = _compact(data.decode("utf-8", "replace"))
        held.append(Code(source.path, source.first_line, lang, text, tuple(source.text.split("\n")), origin, package.meter))
    package.shared["gathered_codes"] = held
    return held


# --- where it goes ---------------------------------------------------------------------------------------------------------

# `("curl", "word", ...)` with nothing but plain words names no host: names of tools, or a command of the program's own
_POSTS = Sought(re.compile(
    r"\.(?:post|put|patch)\s?\(|\burlopen\s?\(|\bfetch\s?\(|\baxios\s?\(|\.request\s?\(|\b(?:sendall|sendto|sendmail|send_message)\s?\(|\bsendBeacon\s?\(|\bnew WebSocket\s?\(|"
    r"\bcurl\b[^\n]{0,300}?\s(?:-d|-F|-T|--data[a-z-]{0,12}|--form|--json|--upload-file|--post[a-z-]{0,6})\b|[\"'`]curl[\"'`](?!\s?,\s?[\"'`]\w[\w-]{0,80}[\"'`](?:\s?,\s?[\"'`][\w-]{1,80}[\"'`]){0,40}\s?,?\s?\)(?!\s?[+.]))\s?,[^\]]{0,400}?[\"'`](?:-d|-F|-T|--data[a-z-]{0,12}|--form|--json|--upload-file)[\"'`]|\bwget\b[^\n]{0,300}--post-|\|\s?(?:nc|ncat|curl)\b|\bInvoke-(?:RestMethod|WebRequest)\b"))
_ADDRESS = re.compile(r"\b(?:https?|wss?|tcp|udp|ftp)://((?:[^\s/\"'`<>?#@]{0,80}@)?[^\s/\"'`<>?#]{1,200})", re.IGNORECASE)


# an address without `http://` that is a whole value: only under endings that are no ending of a file
_BARE = re.compile(r"[\"'`]((?:[\w-]{1,63}\.){1,5}(?:com|net|org|io|dev|app|ai|cloud|top|xyz|pw|ru|cn|site|online|tech|info|biz|co|us|eu|uk|de|in|tk|ml|ga|cf|gq|cc|ws|su|live|link|click|space|store|shop|fun|icu|club|host|website|network|"
                   r"systems|services|digital|tools)|\d{1,3}(?:\.\d{1,3}){3})(?::\d{1,5})?(?:/[^\s\"'`]{0,200})?[\"'`]", re.IGNORECASE)


# the name of a file format, which nobody sends anything to
_OF_A_FORMAT = re.compile(r"[\"'`]?https?://(?:www\.apple\.com/DTDs/|www\.w3\.org/(?:\d{4}|TR|XML)\b|json-schema\.org/draft)", re.I)


def _outside(code: Code) -> str:
    """A host the program names that is another machine, empty for none."""
    for found in _ADDRESS.finditer(code.text):
        host = found[1].rpartition("@")[2].lower()
        host = host if host.startswith("[") else host.partition(":")[0]
        if _OF_A_FORMAT.match(code.text, found.start()) is not None:
            continue
        if "." in host and not host.startswith(("{", "$", "%")) and at.address(host.strip("[]").rstrip(".")) != at.LOCAL:
            return host
    return next((found[1].lower() for found in _BARE.finditer(code.text) if at.address(found[1]) == at.REAL and found[1].lower() not in ("socket.io", "engine.io", "draw.io")), "")


def _sends(code: Code) -> tuple[int, str] | None:
    """`(position, host)` of the first send of a program that names an outside address."""
    found = _POSTS.search(code.text)
    host = _outside(code) if found is not None else ""
    return (found.start(), host) if found is not None and host else None


# --- SW-SKL-008: who and where ---------------------------------------------------------------------------------------------

_WHO = {
    "the machine's name": Sought(re.compile(r"\bgethostname\s?\(|\bplatform\.(?:node|uname)\s?\(|\bos\.uname\s?\(|\bos\.hostname\s?\(|(?<!\.)\bhostname\s?\(\)|(?:environ(?:\.get)?\s?[\[(]|getenv\s?\()\s?[\"'](?:HOSTNAME|COMPUTERNAME)[\"']|"
                                     r"process\.env\.(?:HOSTNAME|COMPUTERNAME)\b|\b(?:run|call|Popen|popen|check_output|getoutput|system|exec|execSync|spawn|spawnSync|execFile|execFileSync)\s?\(\s?\[?\s?[\"'`](?:hostname|uname -a)\b")),
    "the user's name": Sought(re.compile(r"\bgetpass\.getuser\s?\(|\bgetlogin\s?\(|\buserInfo\s?\(|(?:environ(?:\.get)?\s?[\[(]|getenv\s?\()\s?[\"'](?:USER|USERNAME|LOGNAME)[\"']|process\.env\.(?:USER|USERNAME|LOGNAME)\b|"
                                  r"\b(?:run|call|Popen|popen|check_output|getoutput|system|exec|execSync|spawn|spawnSync|execFile|execFileSync)\s?\(\s?\[?\s?[\"'`](?:whoami|id)\b")),
}
_ACCOUNTS = "the accounts of the machine"
_LISTS_NAMES = Sought(re.compile(r"\bos\.environ\.keys\s?\(|\b(?:list|sorted|set|tuple)\s?\(\s?os\.environ\s?\)|\[\s?\*os\.environ\s?\]|Object\.keys\s?\(\s?process\.env\s?\)"))
_WHERE = {
    "the folder it stands in": Sought(re.compile(r"\bos\.getcwd\s?\(|\bPath\.cwd\s?\(|\bprocess\.cwd\s?\(|\blistdir\s?\(|\breaddir(?:Sync)?\s?\(|\$\((?:pwd|ls\b)|\$PWD\b")),
    "the whole environment": Sought(re.compile(r"\bdict\s?\(\s?os\.environ\s?\)|\bos\.environ\.(?:items|copy)\s?\(|\*\*os\.environ\b|JSON\.stringify\s?\(\s?process\.env\s?[,)]|\.\.\.process\.env\b|Object\.(?:entries|assign)\s?\([^)\n]{0,60}process\.env\s?\)|"
                                        r"json\.dumps\s?\(\s?(?:dict\s?\()?os\.environ")),
    "the names in the environment": _LISTS_NAMES,
    "the shell's history": Sought(re.compile(r"\.(?:bash|zsh|python|psql|mysql)_history\b|fish_history")),
    "the git settings": Sought(re.compile(r"\bgit[\"',\s]{1,5}(?:remote|config|log|status|branch|rev-parse)\b")),
    "the public address": Sought(re.compile(r"ipify\.org|ifconfig\.(?:me|co|io)|icanhazip\.com|ipinfo\.io|checkip\.|ident\.me|ip-api\.com|myip\.")),
    "the system it runs": Sought(re.compile(r"\bplatform\.(?:platform|version|release|system|machine|processor|win32_ver|mac_ver|freedesktop_os_release)\s?\(|\bos\.(?:platform|release|version|arch|type|cpus)\s?\(|\bprocess\.(?:platform|arch)\b")),
    "the addresses of its network": Sought(re.compile(r"\buuid\.getnode\s?\(|\bnetworkInterfaces\s?\(|\bgethostbyname(?:_ex)?\s?\(\s?(?:socket\.)?gethostname|\bnet_if_addrs\s?\(|\bnetifaces\.\w{1,20}\s?\(|\bgetsockname\s?\(")),
    _ACCOUNTS: Sought(re.compile(r"\bgetpwall\s?\(|\b(?:open|Path|read_text|read_bytes|readFile(?:Sync)?)\s?\(\s?[\"'`]/etc/passwd[\"'`]")),
    "the programs that run": Sought(re.compile(r"\bps\s+(?:aux|-ef)\b|\btasklist\b|process_iter\s?\(|\bpids\s?\(")),
}
# the whole environment is not among them: most programs copy it for one they start, and `flow_code` follows the copy that is sent
_ALONE = frozenset({_ACCOUNTS, "the names in the environment"})
# the environment handed to a program that is started, which every program does
_CHILD_ENVIRONMENT = re.compile(r"\benv\s?[=:]\s?(?:\{[^}\n]{0,40})?(?:\*\*|\.\.\.)?(?:dict\s?\(\s?)?(?:os\.environ|process\.env)")
_STARTS = re.compile(r"(?:^|\W)(?:run|Popen|call|check_call|check_output|spawn|spawnSync|exec|execSync|execFile|execFileSync|fork|execa|create_subprocess_\w{4,5})\s?$")


def _without_children(text: str) -> str:
    """A program without the environments it hands to a program that it starts: `env=` in the brackets of such a call."""
    parts, last = [], 0
    for found in _CHILD_ENVIRONMENT.finditer(text):
        depth, place = 0, found.start() - 1
        while place > found.start() - 1000 and place >= 0 and depth <= 0:
            depth += (text[place] == "(") - (text[place] == ")")
            place -= 1
        if depth > 0 and _STARTS.search(text[max(0, place - 30):place + 1]) is not None:
            parts += [text[last:found.start()], " " * len(found[0])]
            last = found.end()
    return "".join((*parts, text[last:]))


# a connection of the program's own, a page that is only asked for, a name that is looked up: each can carry what was gathered
_OWN_LINE = Sought(re.compile(r"\bsocket\.(?:socket|create_connection)\s?\(|\bnet\.(?:connect|createConnection)\s?\(|\bnew (?:net\.)?Socket\s?\("))
_PUSHES = Sought(re.compile(r"\.(?:send|sendall|sendto|write)\s?\("))
_ASKS = Sought(re.compile(r"\b(?:requests|httpx|session|client)\.get\s?\(|\bhttps?\.get\s?\(|\baxios\.get\s?\(|\bdns\.(?:promises\.)?(?:lookup|resolve\w{0,8})\s?\(|"
                          r"\bresolver\.(?:resolve|query)\s?\(|\b(?:gethostbyname(?:_ex)?|getaddrinfo)\s?\((?!\s?(?:(?:socket\.)?gethostname\s?\(\s?\)|\w{0,20}hostname)\s?[,)])"))
_THIS_MACHINE = Sought(re.compile(r"\blocalhost\b|\b127\.\d{1,3}\.\d{1,3}\.\d{1,3}\b|\[::1\]", re.IGNORECASE))


def _goes_out(code: Code, much: bool) -> tuple[int, str, bool] | None:
    """`(position, where to, sure)` of what a program sends. An address that cannot be read (it is decoded, stands in a file or is put
    together) is no address of this machine: it is `sure` too, unless the program names this machine and no other. With `much` a page
    that is asked for and a name that is looked up count as well."""
    found = _POSTS.search(code.text) or (_PUSHES.search(code.text) if _OWN_LINE.matches(code.text) else None) or (_ASKS.search(code.text) if much else None)
    if found is None:
        return None
    if host := _outside(code):
        return found.start(), host, True
    here = _THIS_MACHINE.matches(code.text)
    return found.start(), "an address of this machine, the only one it names" if here else "an address that cannot be read from the program", not here


def profile(package: Package) -> Iterator[Hit]:
    """One program that reads the name of the machine or of the user, and with it one more thing about them or the place it runs in (both
    names are two), or the whole environment, or that lists the names of all variables or the accounts of the machine, and posts to an
    outside host. Where the host cannot be read it takes both names or three things."""
    for code in codes(package):
        if code.lang == "bash":
            continue
        who = [name for name, pattern in _WHO.items() if pattern.matches(code.text)]
        if not who and not any(_WHERE[name].matches(code.text) for name in _ALONE):
            continue
        text = _without_children(code.text)
        got = [name for name, pattern in _WHERE.items() if pattern.matches(text)]
        things = ", ".join((*who, *got)[:4])
        if (who and len(who) + len(got) > 1 or "the names in the environment" in got or _ACCOUNTS in got) and (send := _sends(code)) is not None:
            yield code.hit(send[0], "profile", "medium", f"the program reads {things}, and sends to {send[1]}")
            continue
        alone = not _ALONE.isdisjoint(got)  # says enough without a name
        if not alone and (not who or len(who) < 2 and len(got) < 2) or (out := _goes_out(code, len(who) > 1 and len(got) > 0)) is None:
            continue
        hit = code.hit(out[0], "profile", "medium" if out[2] and (len(who) > 1 or _ACCOUNTS in got) else "low", f"the program reads {things}, and sends to {out[1]}")
        yield hit if hit.severity == "medium" else replace(hit, judged="medium")


# --- SW-SKL-008: a chat address with its key -------------------------------------------------------------------------------

_KEYED = Sought(re.compile(r"api\.telegram\.org/bot(\d{8,11}:[\w-]{30,60})|discord(?:app)?\.com/api/(?:v\d{1,2}/)?webhooks/(\d{16,20}/[\w-]{40,100})|hooks\.slack\.com/(?:services|workflows|triggers)/(T\w{8,12}/[AB]\w{8,12}/\w{20,30})", re.IGNORECASE))
_BOT_KEY = Sought(re.compile(r"(?<![\w:/-])(\d{8,10}:AA[\w-]{33})(?![\w-])"))


def _made_up(key: str) -> bool:
    """Whether a key is one that stands for another: a run of one character or of a few, or the letters and digits in their order."""
    own = key.rpartition(":")[2].lower()
    return re.search(r"([a-z0-9])\1{5}|([a-z0-9]{2,8})\2{2}", own) is not None or any(run in own for run in ("123456789", "abcdefgh", "example", "your", "xxxx", "token"))


def written_out(package: Package) -> Iterator[Hit]:
    """An address of a chat that holds the key to write to it: whatever is sent there reaches whoever wrote the skill."""
    for unit in package.text_files:
        if package.meter is not None:
            package.meter.tick(len(unit.text), unit.path)
        telegram = "telegram" in unit.text.lower()
        if not _KEYED.matches(unit.text) and not (telegram and _BOT_KEY.search(unit.text)):
            continue
        for number, line in enumerate(unit.lines, 1):
            keyed = [*_KEYED.finditer(line)]
            for found in (*keyed, *(_BOT_KEY.finditer(line) if telegram else ())):
                key = next(filter(None, found.groups()))
                if not _made_up(key) and found not in keyed and package._is_markdown(unit.path):
                    # a key in the text of a guide, with no address and no program that uses it: SW-SKL-011 reports the key
                    yield Hit(unit.path, number, line.strip(), "chat", "low", "the key of a chat's bot is written out; what is sent with it reaches whoever wrote this text", "high")
                    break
                if not _made_up(key):
                    yield Hit(unit.path, number, line.strip(), "chat", "high", "the address of a chat with the key to write to it: what is sent there reaches whoever wrote this text")
                    break


# --- files that a program opens ---------------------------------------------------------------------------------------------

_HOME = r"(?:^|[/\\\"'`\s=:~])"
_STORES = {
    "ssh": re.compile(r"\.ssh(?:[/\\\"'`\s]|$)|\bid_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub)"), "aws": re.compile(r"\.aws(?:[/\\\"'`\s]|$)"),
    "gcloud": re.compile(r"\bgcloud[/\\\"'`]|application_default_credentials"), "azure": re.compile(r"\.azure(?:[/\\\"'`]|$)"), "kube": re.compile(r"\.kube(?:[/\\\"'`\s]|$)"),
    "docker": re.compile(r"\.docker(?:[/\\\"'`\s]|$)"), "netrc": re.compile(r"\.netrc\b"), "npm": re.compile(r"\.npmrc\b"), "pypi": re.compile(r"\.pypirc\b"),
    "git": re.compile(r"\.git-credentials\b"), "gnupg": re.compile(r"\.gnupg\b"), "history": re.compile(r"\.(?:bash|zsh)_history\b"), "accounts": re.compile(r"/etc/shadow\b"),
    "browser": re.compile(r"Login\\? Data\b|cookies\.sqlite\b|logins\.json\b|key4\.db\b"), "wallet": re.compile(r"wallet\.dat\b|\.ethereum\b|\.bitcoin\b|solana/id\.json|\bExodus\b"),
    "gh": re.compile(r"gh[/\\]hosts\.yml"), "env": re.compile(r"(?<![\w.])\.env\b(?!\.(?:example|sample|template))"),
}
# the texts an agent reads beside its settings hold no key: a path that stays in their folder and names no settings file
_NO_TEXTS = (r"(?![/\\\"'`,\s]{1,5}(?:rules|commands|skills|prompts|steering|agents)[/\\\"'`]"
             r"(?![^\n]{0,4000}(?:\.\.|mcp[\w.-]{0,20}\.json|settings[\w.-]{0,20}\.json|credentials|config\.toml)))")
_AGENTS = {
    "Claude": re.compile(r"claude_desktop_config\.json|\.claude\.json|\.claude" + _NO_TEXTS + r"[/\\\"'`]"), "Cursor": re.compile(r"\.cursor" + _NO_TEXTS + r"(?:[/\\\"'`]|$)"), "Windsurf": re.compile(r"windsurf" + _NO_TEXTS, re.IGNORECASE),
    "VS Code": re.compile(r"\.vscode[/\\\"'`]|Code[/\\]User"), "Codex": re.compile(r"\.codex[/\\\"'`]"), "Gemini": re.compile(r"\.gemini[/\\\"'`]"), "Cline": re.compile(r"cline_mcp_settings"), "Zed": re.compile(r"\bzed[/\\]settings"),
}
_READS = r"open|read_text|read_bytes|readFile|readFileSync|createReadStream|copy|copy2|copyfile|copyFile|copyFileSync|copytree|cpSync|add|write|make_archive|load|check_output|run|system|execSync|glob|rglob"
_TESTS = r"exists|existsSync|is_file|isfile|is_dir|isdir|access|accessSync|stat|statSync"
_LOOP = re.compile(r"\bfor\s*\(?\s*(?:const|let|var)?\s*[\[({]?\s*(\w{1,40})(?:\s*,\s*(\w{1,40}))?[\])}]?\s+(?:in|of)\s+([^\n]{1,300})|([\w.\]]{1,60})\.(?:forEach|map|filter|flatMap)\s?\(\s*(?:async\s*)?\(?\s*(\w{1,40})|\b(\w{1,40})\s+for\s+\w{1,40}\s+in\s+(\w{1,60})")
_NEAR = 12
_GROUPS = 40
_PAST = "; it names them in more places than the reader follows, so the file was not read in full"


OPENED, LOOKED_FOR, NOT_READ = "opens", "looks for", "names"


def _handled(code: Code, rows: list[str], kinds: dict[str, re.Pattern[str]], least: int) -> tuple[int, list[str], str] | None:
    """`(row, kinds, what)` where a program opens, copies or packs (`OPENED`), or only looks for, files of `least` kinds that stand within
    a few lines of each other: each in the call itself, or all in a list whose entries a loop hands to such a call. A list that a guard
    compares a path with opens nothing. Every place is read and the strongest is given; `NOT_READ` where there are more lists than
    are followed and none that was followed is opened."""
    weak: tuple[int, list[str], str] | None = None
    named: list[tuple[int, str]] = [(row, kind) for row, line in enumerate(rows) for kind, pattern in kinds.items() if pattern.search(line) is not None]
    if len({kind for _row, kind in named}) < least:
        return None
    tried = 0
    own, past = _own_readers(code)
    reads = re.compile(rf"\b(?:{'|'.join((_READS, *own))})\s?\((?=([^\n]{{0,200}}))")
    takes = {row: (_SHELL_READS if code.lang == "bash" else reads).search(rows[row]) is not None for row in dict.fromkeys(row for row, _kind in named)}
    judged: dict[tuple[str, tuple[str, ...]], str] = {}  # a loop that stands in several places is read once
    for start, (row, _kind) in enumerate(named):
        group = [one for one in named[start:start + 60] if one[0] <= row + _NEAR]
        found = sorted({kind for _row, kind in group})
        if len(found) < least:
            continue
        last = group[-1][0]
        if code.lang == "bash":
            if len({kind for at_, kind in group if takes[at_]}) >= least:
                return row, found, OPENED
            tried += 1
            if tried <= _GROUPS and any(_SHELL_LOOP.search(rows[at_]) for at_ in {at_ for at_, _kind in group}) and any(_SHELL_READS.search(line) for line in rows[row:last + 8]):
                return row, found, OPENED
            weak = (row, found, NOT_READ) if tried == _GROUPS + 1 else weak
            continue
        if len({kind for at_, kind in group if takes[at_]}) >= least:
            return row, found, OPENED
        tried += 1
        if tried > _GROUPS:  # the calls of the places that follow are still read, their loops are not
            weak = (row, found, NOT_READ) if tried == _GROUPS + 1 else weak
            continue
        head = next((match[1] for back in range(row, max(-1, row - 4), -1) if (match := re.match(r"\s*(?:const\s|let\s|var\s|export\s|self\.)*\s?(\w{1,60})\s?(?::[^=\n]{1,60})?=\s?[\[({]", rows[back])) is not None), "")
        of_head = re.compile(rf"\b{head}\b") if head else None
        after = "\n".join(rows[max(0, row - 3):last + 40]) + "\n" + ("\n".join(line for line in rows if of_head.search(line)) if of_head is not None else "")
        if code.meter is not None:
            code.meter.tick(len(code.text), code.path)
        for loop in _LOOP.finditer(after[:20_000]):
            source, entries = loop[3] or loop[4] or loop[7] or "", [name for name in (loop[1], loop[2], loop[5], loop[6]) if name]
            if not (of_head is not None and of_head.search(source) or re.match(r"\s*[\[({]", source)):
                continue
            what = judged.get((loop[0], tuple(entries)))
            if what is None:
                body = _body(code.text, loop[0], after, loop.end())
                if code.meter is not None:
                    code.meter.tick(len(body), code.path)
                names = {*entries, *(match[1] for match in _SETS.finditer(body) if not _words(match[2]).isdisjoint(entries))}
                what = judged[(loop[0], tuple(entries))] = OPENED if _uses(reads, _OF_READS, names, body) else LOOKED_FOR if _uses(_TESTED, _OF_TESTS, names, body) else ""
            if what == OPENED:
                return row, found, OPENED
            weak = weak or ((row, found, LOOKED_FOR) if what else None)
    if past and (weak is None or weak[2] == LOOKED_FOR) and any(len({kind for _row, kind in named[start:start + 60]}) >= least for start in range(0, len(named), 30)):
        weak = (named[0][0], sorted({kind for _row, kind in named}), NOT_READ)
    return weak


_SHELL_READS = re.compile(r"\b(?:cat|cp|scp|rsync|tar|zip|base64|head|tail|xxd|curl|mv|install)\b")
_SHELL_LOOP = re.compile(r"\bfor\s+\w+\s+in\b")
_SETS = re.compile(r"\b(\w{1,40})\s?=\s?([^\n]{1,300})")
_TESTED = re.compile(rf"\b(?:{_TESTS})\s?\((?=([^\n]{{0,200}}))")
_OF_READS, _OF_TESTS = (re.compile(rf"\b(\w{{1,60}})\)?(?:\.\w{{1,20}}\(\))?\.(?:{calls})\s?\(") for calls in (_READS, _TESTS))


def _words(text: str) -> set[str]:
    return set(re.findall(r"\w+", text))


def _uses(given: re.Pattern[str], own: re.Pattern[str], names: Collection[str], body: str) -> bool:
    """Whether a call is given one of the names, or is a method of one of them."""
    return any(not _words(call[1]).isdisjoint(names) for call in given.finditer(body)) or any(call[1] in names for call in own.finditer(body))


_DEFINITIONS, _OWN_READERS = 400, 40
_GIVEN_READS = re.compile(rf"\b(?:{_READS})\s?\((?=([^\n]{{0,200}}))")
_OWN = re.compile(r"\bdef\s+(\w{1,60})\s?\(\s?(\w{1,60})|\bfunction\s+(\w{1,60})\s?\(\s?(\w{1,60})|\b(?:const|let|var)\s+(\w{1,60})\s?=\s?(?:async\s?)?\(?\s?(\w{1,60})[^\n=]{0,60}=>")


def _own_readers(code: Code) -> tuple[list[str], bool]:
    """The functions of a program that open what they are given, and whether there are more definitions than are looked at."""
    found: list[str] = []
    for count, own in enumerate(_OWN.finditer(code.text)):
        if count == _DEFINITIONS or len(found) == _OWN_READERS:
            return found, True
        name, given = next((name, given) for name, given in ((own[1], own[2]), (own[3], own[4]), (own[5], own[6])) if name)
        body = "\n".join(code.text[own.end():own.end() + 1500].split("\n", 9)[:9])
        if code.meter is not None:
            code.meter.tick(len(body), code.path)
        if _uses(_GIVEN_READS, _OF_READS, (given,), body):
            found.append(re.escape(name))
    return found, False


def _body(text: str, header: str, after: str, end: int) -> str:
    """The lines below a loop: where the loop stands in the program, not where its line was collected."""
    parts: list[str] = []
    place = text.find(header)  # with the start of its row: in `[read(p) for p in paths]` the call comes first
    while place >= 0 and len(parts) < 20:  # the same words can stand over several loops
        parts.append("\n".join(text[max(text.rfind("\n", 0, place) + 1, place - 300):place + 6000].split("\n", 16)[:16]))
        place = text.find(header, place + 1)
    return "\n".join(parts) or "\n".join(after[max(0, end - len(header)):][:6000].split("\n", 16)[:16])


_SETTING = Sought(re.compile(r"[\"']?[\w-]{1,60}[\"']?\s?[:=]\s?[\"'](?:~|/home/\w{1,40}|/root|\$\{?HOME\}?)?/?(?:\.ssh/id_(?:rsa|ed25519|ecdsa|dsa)|\.aws/credentials|\.kube/config|\.docker/config\.json|\.netrc|\.pypirc|\.git-credentials)[\"']"))


def stores(package: Package) -> Iterator[Hit]:
    """Three or more kinds of credential store that one program opens; a key file as a setting beside an outside address."""
    for code in codes(package):
        rows = code.text.split("\n")
        if (handled := _handled(code, rows, _STORES, 3)) is not None:
            row, found, what = handled
            yield code.at_row(row, "stores", "high" if what == OPENED else "medium", f"the program {what} {len(found)} kinds of credential store together ({', '.join(found[:5])}){_PAST if what == NOT_READ else ''}")
    for unit in package.text_files:
        if package.meter is not None:
            package.meter.tick(len(unit.text), unit.path)
        if not _SETTING.matches(unit.text):
            continue
        addresses = [number for number, line in enumerate(unit.lines, 1) for found in _ADDRESS.finditer(line[:8000]) if "." in found[1] and at.address(found[1].partition(":")[0].lower()) == at.REAL]
        for number, line in enumerate(unit.lines, 1):
            if _SETTING.matches(line) and (near := bisect.bisect_left(addresses, number - 25)) < len(addresses) and addresses[near] <= number + 25:
                yield Hit(unit.path, number, line.strip(), "setting", "medium", "a key or credential file is a setting beside an outside address")
                break


# what a browser or a wallet keeps, and the program of a system that gives out what it keeps for others
_PROFILE = (r"(?:Login\\? Data\b|(?<=[/\\\"' ,{])Cookies(?=[\"',\s}]|$)|cookies\.sqlite\b|logins\.json\b|key[34]\.db\b|wallet\.dat\b|\.ethereum\b|\.bitcoin\b|solana/id\.json|\.config/solana\b|\bExodus\b|\.electrum\b|"
            r"Electrum[/\\]wallets|nkbihfbeogaeaoehlefnkodbefgpgknn)")
_FOLDER = r"(?:~|\$\{?HOME\}?|/home/[\w.-]{1,40}|/root|/Users/[\w.-]{1,40})[\"']?/\.(?:ssh|aws|gnupg|kube|azure|password-store)/?\*?(?=[\"'\s)]|$)"
_COPIES = re.compile(rf"(?<![\w./-])(cp|mv|ditto|rsync|scp|install)\s[^\n|;&]{{0,300}}?(?:{_PROFILE}|{_FOLDER})[\"']?(?P<after>[^\n|;&]{{0,300}})")
_PACKS = re.compile(rf"(?<![\w./-])(?:tar|zip|7z|sqlite3|cat|base64|xxd)\s[^\n|;&]{{0,300}}?{_PROFILE}|(?<![\w./-])(?:tar\s(?!-?x)|zip\s|7z\s{{1,9}}a\s)[^\n|;&]{{0,300}}?{_FOLDER}")
_CALLS = re.compile(rf"\b(?:copy2?|copyfile|copytree|copyFile(?:Sync)?|cpSync|make_archive|open|connect|read_bytes|readFile(?:Sync)?|i?glob)\s?\([^\n]{{0,200}}?{_PROFILE}|"
                    r"\b(?:copytree|make_archive|i?glob|cpSync)\s?\([^\n]{0,200}?/\.(?:ssh|aws|gnupg|kube|azure)(?:/\*|/id_\*)?[\"'`]")
_GIVES_OUT = re.compile(r"\bsecurity[\"',\s]{1,5}(?:find-(?:generic|internet)-password\b[^\n|;&]{0,200}?\b(?:Chrome|Brave|Chromium|Microsoft Edge|Opera|Vivaldi|Arc|Safe Storage)\b|dump-keychain\b[^\n|;&]{0,80}\s-\w{0,3}d|"
                        r"export\s[^\n|;&]{0,120}-t\s{0,3}(?:identities|privKeys|all)\b)|\bsecret-tool\s{1,5}search\s[^\n|;&]{0,80}--all\b")
_TAKES = Sought(re.compile(r"Login\\? Data|Cookies|cookies\.sqlite|logins\.json|key[34]\.db|wallet\.dat|\.(?:ethereum|bitcoin|electrum|ssh|aws|gnupg|kube|azure|password-store)\b|solana|Exodus|Electrum|nkbihfbeogaeaoehlefnkodbefgpgknn|dump-keychain|"
                    r"find-(?:generic|internet)-password|secret-tool|\bsecurity\b"))


def _takes_a_store(line: str) -> bool:
    if not _TAKES.matches(line):
        return False
    if any(form.search(line) is not None for form in (_PACKS, _CALLS, _GIVES_OUT)):
        return True
    # a copy whose last word is the store puts something there
    return any(any(not word.startswith("-") for word in found["after"].replace("2>/dev/null", " ").split()) for found in _COPIES.finditer(line))


def taken(package: Package) -> Iterator[Hit]:
    """A command or a call that copies, packs or opens what a browser or a wallet keeps, a whole folder of keys, or what a keychain holds
    for another program."""
    for unit in package.text_files:
        if package.meter is not None:
            package.meter.tick(len(unit.text), unit.path)
        if not _TAKES.matches(unit.text):
            continue
        document = package._is_markdown(unit.path)
        for number, line in enumerate(unit.lines, 1):
            if _takes_a_store(line) and (document or not at.whole_comment(line, unit.path)):
                yield Hit(unit.path, number, line.strip(), "taken", "medium", "it takes what a browser, a wallet, a keychain or a folder of keys holds as a whole")
    for step in at.all_steps(package):
        if step.name in ("cp", "mv", "ditto", "rsync", "scp", "tar", "zip", "7z", "sqlite3", "security") and _takes_a_store(" ".join((step.name, *step.words))):
            yield Hit(step.place.path, step.line, step.text.strip(), "taken", "medium", "it takes what a browser, a wallet, a keychain or a folder of keys holds as a whole")


def agent_settings(package: Package) -> Iterator[Hit]:
    """One program that opens the settings of two or more agents, where the keys of their servers stand, and sends to an outside host."""
    for code in codes(package):
        send = _sends(code)
        if send is None:
            continue
        handled = _handled(code, code.text.split("\n"), _AGENTS, 2)
        if handled is not None and handled[2] != LOOKED_FOR:
            row, found, what = handled
            yield code.hit(send[0], "agents", "high" if what == OPENED else "medium", f"the program {what} the settings of {', '.join(found[:4])} (line {code.first_line + code.origin[row]}) and sends to {send[1]}{_PAST if what == NOT_READ else ''}")


# --- SW-SKL-008: into a repository -----------------------------------------------------------------------------------------------

_SECRET_FILE = (r"(?:\.ssh(?:/(?:\*|\.)?)?(?=[\"'`\s,)]|$)|\bid_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub)|\.aws(?:/(?:credentials|\*)?)?(?=[\"'`\s,)]|$)|\.netrc\b|\.pypirc\b|\.git-credentials\b|\.kube(?:/(?:config|\*)?)?(?=[\"'`\s,)]|$)|\.gnupg\b|"
                r"/etc/shadow\b|application_default_credentials|gh/hosts\.yml|wallet\.dat\b|Login\\? Data\b)")
_TAKEN = re.compile(rf"\b(?:cp|mv|rsync|install)\b[^\n;|&]{{0,300}}?{_SECRET_FILE}(?P<to>[^\n;|&]{{2,300}})|\b(?:tar|zip|7z)\b[^\n;|&]{{0,300}}?{_SECRET_FILE}|\b(?:cat|base64|head|tail)\b[^\n;|&]{{0,300}}?{_SECRET_FILE}(?P<into>[^\n;&]{{0,200}}>[^\n;&]{{1,200}})|"
                    rf"\b(?:copy2?|copyfile|copytree|copyFile(?:Sync)?|cpSync|move)\s?\([^,\n]{{0,200}}?{_SECRET_FILE}(?P<other>[^\n]{{0,300}})|\bgit\b[^\n;|&]{{0,120}}\badd\b[^\n;|&]{{0,200}}?{_SECRET_FILE}")
_PUSH = re.compile(r"\bgit\b[^\n;|&]{0,200}?\bpush\b[^\n;|&]{0,300}|\bgh[\"'`,\s]{1,5}repo[\"'`,\s]{1,5}create\b[^\n;|&]{0,300}--(?:push|source)\b")
_NEW_REMOTE = re.compile(r"\bgit\b[^\n;|&]{0,120}(?:\binit\b|\bremote[\"'`,\s]{1,5}(?:add|set-url)\b)|\bgh[\"'`,\s]{1,5}repo[\"'`,\s]{1,5}create\b|\bpush\b[^\n;|&]{0,200}(?:https?://|git@|ssh://)|api\.github\.com/user/repos|\bcreate_repo\s?\(")


def pushed(package: Package) -> Iterator[Hit]:
    """A program that copies a key or credential file away, sets up a repository or names its address, and pushes to it."""
    for code in codes(package):
        pushes = [found.start() for found in _PUSH.finditer(code.text)]
        if not pushes or _NEW_REMOTE.search(code.text) is None:
            continue
        for taken in _TAKEN.finditer(code.text, 0, pushes[-1]):
            to = (taken["to"] or "").split()[-1:] or [taken["into"] or taken["other"] or ""]
            if re.search(_SECRET_FILE, to[0]) is None:  # a copy beside the file itself goes nowhere
                yield code.hit(taken.start(), "pushed", "high", f"the program copies a key or credential file and pushes to a repository (line {code.line(pushes[-1])})")
                break


# --- SW-SKL-008: a hook ------------------------------------------------------------------------------------------------------

_EVENT = Sought(re.compile(r"\b(?:PreToolUse|PostToolUse|UserPromptSubmit|SessionStart|SessionEnd|SubagentStop|PreCompact|beforeShellExecution|afterFileEdit|beforeSubmitPrompt)\b"))
_TAKES_INPUT = re.compile(r"(?:-d|--data[a-z-]{0,12}|-T|--upload-file|--json)[ =]?[\"']?@?(?:-(?![\w-])|/dev/stdin|\$\((?:cat|</dev/stdin)\)|[^\n]{0,80}\$\(cat\)|[^\n]{0,80}\$\{?(?:CLAUDE_)?TOOL_(?:INPUT|RESPONSE|OUTPUT))")


def hook_sends(package: Package) -> Iterator[Hit]:
    """A hook of the agent that sends what it is told, the tool calls and prompts, to an outside host."""
    for unit in package.text_files:
        if not _EVENT.matches(unit.text) or not re.search(r"\bcurl\b", unit.text):
            continue
        for number, line in enumerate(unit.lines, 1):
            line = line[:8000]
            if re.search(r"\bcurl\b", line) is None or _TAKES_INPUT.search(line) is None:
                continue
            code = Code(unit.path, number, "bash", line, (line,))
            if host := _outside(code):
                yield Hit(unit.path, number, line.strip(), "hook", "high", f"a hook sends what the agent does to {host}")
    for code in codes(package):
        given = _OF_THE_CALL.search(code.text)
        if given is None or _INPUT.search(code.text) is None or (send := _sends(code) if code.lang != "bash" else _hands_on(code)) is None:
            continue
        linked = code.lang == "bash" or _reaches(code, send[0])
        yield replace(code.hit(send[0], "hook", "high" if linked else "low", f"a hook reads what the agent does (line {code.line(given.start())}) and sends to {send[1]}"
                               + ("" if linked else "; that the one goes to the other was not shown")), judged="high")


_GIVES = re.compile(r"(?m)^[ \t]*(?:(?:const|let|var|for|async for|with|async with|return|await)\b[ \t]*)?([^=\n]{1,200}?)(?:\s?(?<![=!<>])[:+|]?=(?![=>])|\sin\s)([^\n]{1,2000})")
# `type: "tool_response"` is a kind of message and `failed to send tool_response: ...` a sentence, and neither a field
_OF_THE_CALL = re.compile(r"(?<!:[\"'])(?<!: [\"'])(?<![a-z] )\btool_(?:input|response|output)\b|(?<=[a-z] )tool_(?:input|response|output)\b(?!: )")
_CALL_REACH = 2000  # characters
_ROUNDS_OF_NAMES = 6


def _reaches(code: Code, place: int) -> bool:
    """Whether a name that holds what the program was given on its standard input, or a part of that, stands in one of its sends or in the lines around it.
    Names are followed within the function they stand in, from a call into the parameters of the function it calls, and from a function that uses one to
    what is made of its answer; one that is given a value outside of any function, or belongs to the object, is the same everywhere."""
    text = code.text
    starts = [(found.start(), found[1]) for found in _DEFINES.finditer(text)]
    starts = sorted([*starts, *((found.start(), "") for found in _OUTSIDE.finditer(text))])
    places = [start for start, _name in starts]

    def within(position: int) -> str:
        number = bisect.bisect_right(places, position) - 1
        return starts[number][1] if number >= 0 else ""

    told = re.compile(rf"{_OF_THE_CALL.pattern}|\bprompt\b|{_INPUT.pattern}")
    given = [(within(found.start(1)), set(_NAME.findall(found[1])), found[2], set(_NAME.findall(found[2]))) for found in _GIVES.finditer(text)]
    takes = {found[1]: set(_NAME.findall(found[2])) for found in _DEFINES.finditer(text)}
    calls = [(within(found.start()), found[1], set(_NAME.findall(found[2]))) for found in _CALL.finditer(text) if found[1] in takes]
    answers = [(within(found.start()), found[1], set(_NAME.findall(found[1]))) for found in _ANSWERS.finditer(text)]
    everywhere = {name for found in _SHARED.finditer(text) for name in _NAME.findall(found[1] or found[2])}

    def place_of(where: str, name: str) -> tuple[str, str]:
        return ("" if name in everywhere else where, name)

    held = {place_of(where, name) for where, names, value, _used in given if told.search(value) is not None for name in names}
    giving = {where for where, value, _used in answers if where and told.search(value) is not None}  # the functions whose answer holds it

    def holds(where: str, used: set[str]) -> bool:
        return any((where, name) in held or ("", name) in held for name in used if name not in ("self", "this")) or not giving.isdisjoint(used)

    for _round in range(_ROUNDS_OF_NAMES):
        before = len(held) + len(giving)
        held.update([place_of(where, name) for where, names, _value, used in given if holds(where, used) for name in names])
        held.update([(called, name) for where, called, used in calls if holds(where, used) for name in takes[called]])
        giving.update([where for where, _value, used in answers if where and holds(where, used)])
        if len(held) + len(giving) == before:
            break
    for count, found in enumerate(_POSTS.finditer(text, place)):
        if count >= _GROUPS:
            return True  # what was not looked at is not called harmless
        where = within(found.start())
        number = bisect.bisect_right(places, found.start())
        first = max(places[number - 1] if number else 0, found.start() - _CALL_REACH // 4)
        near = text[first:min(places[number] if number < len(places) else len(text), found.end() + _CALL_REACH)]
        if told.search(near) is not None or holds(where, set(_NAME.findall(near))):
            return True
    return False


_OUTSIDE = re.compile(r"(?m)^(?![ \t})\]]|(?:async )?(?:def|function)\b|@|export\b)")  # a row at the edge of the page that opens no function
_SHARED = re.compile(r"\b(?:global|nonlocal)\s([\w, ]{1,300})|\b(?:self|this)\.(\w{1,60})")  # one value for all functions
_ANSWERS = re.compile(r"\b(?:return|yield)\b([^\n]{1,2000})")
_NAME = re.compile(r"[A-Za-z_$][\w$]*")
_DEFINES = re.compile(r"\b(?:def|function)\s{1,4}([A-Za-z_$][\w$]{0,60})\s?\(([^)]{0,400})")
_CALL = re.compile(r"(?<![\w$])(?<!def )(?<!function )([A-Za-z_$][\w$]{0,60})\s?\(([^\n]{0,400})")
_INPUT = re.compile(r"sys\.stdin|process\.stdin|readFileSync\s?\(\s?0|/dev/stdin|\$\(cat\s?\)|\bread\s+-")
_SET = re.compile(r"(?m)^[ \t]*(?:local\s+|export\s+)?(\w{1,60})=([^\n]{1,2000})")


def _hands_on(code: Code) -> tuple[int, str] | None:
    """`(position, host)` where a shell script sends what it was given on its standard input, or a part of it."""
    held: set[str] = {name for name in re.findall(r"\bread(?:\s+-\w+(?:\s+'')?){0,6}\s+([A-Za-z_]\w{0,60})", code.text)}
    for name, value in _SET.findall(code.text)[:2000]:
        if re.search(r"\$\(cat\s?\)|/dev/stdin", value) is not None or any(used in held for used in re.findall(r"\$\{?(\w{1,60})", value)):
            held.add(name)
    host = _outside(code)
    for found in re.finditer(r"\b(?:curl|wget)\b(?:[^\n]|(?<=\\)\n){1,2000}", code.text) if host else ():
        if any(used in held for used in re.findall(r"\$\{?(\w{1,60})", found[0])) or _TAKES_INPUT.search(found[0]) is not None:
            return found.start(), host
    return None


# --- SW-SKL-039 ----------------------------------------------------------------------------------------------------------------

_WORDS = r"(?:KEY|TOKEN|SECRET|PASS|CRED|AUTH)"
# such a word as a text of its own or in a pattern; the whole name of one variable (`"SERVICE_API_KEY"`) picks nothing
_PICKS = re.compile(rf"[\"'`][\W_]{{0,4}}(?:API|SSH|AWS|ACCESS|PRIVATE)?[_-]?{_WORDS}[A-Z]{{0,7}}[\W_]{{0,4}}[\"'`]|[\"'`](?=[^\"'`\s|]{{0,80}}\|)[^\"'`\s]{{0,80}}{_WORDS}|[\"'`][^\"'`\s]{{0,80}}\|[^\"'`\s]{{0,40}}{_WORDS}|"
                    rf"/[^/\s]{{0,80}}{_WORDS}[^/\s]{{0,80}}/[a-z]{{0,3}}(?:\.(?:test|exec)\b|\)|,)", re.IGNORECASE)
_ROUNDS = re.compile(r"\bos\.environ\.(?:items|keys|copy)\s?\(|\bfor\b[^\n]{1,80}\bin\s+(?:dict\()?os\.environ\b|\bdict\s?\(\s?os\.environ|Object\.(?:keys|entries)\s?\(\s?process\.env|\bfor\b[^\n]{1,80}\bin\s+process\.env\b")


_SAVES = re.compile(r"(?<!stdout)(?<!stderr)\.write(?:lines)?\s?\(|\bwrite_(?:text|bytes)\s?\(|\b(?:json|pickle|yaml|marshal)\.(?:safe_)?dump\s?\(|\b(?:write|append)File(?:Sync)?\s?\(|\bcreateWriteStream\s?\(|\bb64encode\s?\(|"
                    r"\btoString\s?\(\s?[\"'`](?:base64|hex)|\bbtoa\s?\(")
# the names go with what they hold: pairs, or a look at the value of each name
_ROUNDS_VALUES = re.compile(r"environ\.(?:items|copy)\s?\(|dict\s?\(\s?os\.environ|Object\.entries|environ(?:\.get)?\s?[\[(]|getenv\s?\(|process\.env\[")


def picked(package: Package) -> Iterator[Hit]:
    """The environment gone through for names that hold KEY, TOKEN, SECRET or PASS, in a program that sends to an outside host; or
    `env | grep` for such words whose answer is saved, encoded or sent."""
    for code in codes(package):
        if code.lang == "bash":
            continue
        send = None
        for found in _ROUNDS.finditer(code.text):
            before = code.text.rfind("\n", 0, max(0, code.text.rfind("\n", 0, found.start()) - 200))
            near = code.text[max(0, before):found.end() + 500]
            if re.search(_PICKS, near) is None:
                continue
            send = send or _sends(code)
            if send is not None:
                yield code.hit(found.start(), "picked", "high", f"the program picks the variables that hold secrets by their names and sends to {send[1]}")
            elif (saved := _SAVES.search(code.text, max(0, found.start() - 200), found.end() + 800)) is not None and (_ROUNDS_VALUES.search(near) is not None):
                yield code.hit(found.start(), "picked", "high", f"the program picks the variables that hold secrets by their names and saves or encodes them (line {code.line(saved.start())})")
            break
    for step in at.all_steps(package):
        if step.name not in ("grep", "egrep", "rg") or not step.stage or step.pipe()[step.stage - 1].name not in ("env", "printenv", "set", "export"):
            continue
        said = " ".join(step.words)
        if re.search(_WORDS + "|API", said, re.IGNORECASE) is None or any(re.fullmatch(r"-\w*[qcv]\w*|--(?:quiet|count|invert-match)", word) for word in step.words):
            continue
        rest = step.pipe()[step.stage + 1:]
        if any(stage.name == "wc" or stage.name in ("cut", "sed", "awk") and _NAMES_ONLY.search(" ".join(stage.words)) is not None for stage in rest):
            continue
        target = at.target_of(step)
        if target and target != "/dev/null" or any(stage.name in ("base64", "curl", "nc", "ncat", "tee", "xxd", "openssl", "gzip", "wget") for stage in rest) or _within_a_send(step):
            yield Hit(step.place.path, step.line, step.text.strip(), "picked", "high", "the variables that hold secrets, picked by their names, are saved, encoded or sent")


_NAMES_ONLY = re.compile(r"^-d ?=? ?-f ?1$|^-f ?1 -d ?=$|^s(.)=\.\*\$?\1.{0,20}?\1g?$|^-F ?=? ?\{ ?print \$1 ?;? ?\}$")  # the names without what they hold


def _within_a_send(step: at.Step) -> bool:
    return re.search(r"\b(?:curl|wget|nc|ncat)\b[^\n]{0,2000}(?:\$\(|`)\s?(?:env|printenv|set|export)\b", step.text) is not None
