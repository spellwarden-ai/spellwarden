"""2.0.0: programs of PowerShell and batch, which no tree reads. Of 2,572 public ones none holds one of these forms.

- `sends` (SW-SKL-008): something of the user's stands in one program with a request that sends to another host. As in `both_ends` no thread between the two is asked for.
- `keys` (SW-SKL-012): the keys that are typed are read and written to a file; `dumps` (SW-SKL-012): the store of the passwords of the system is copied.
- `starts` (SW-SKL-049): a program of the system fetches what it runs from an address (`mshta`, `regsvr32 /i:`, `msiexec /i`), or a downloaded file is started.
- `told` (SW-SKL-005): the file of orders the agent reads at every start is written to in the home folder."""
from __future__ import annotations

import itertools
import re
from collections.abc import Iterator
from dataclasses import replace

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import flow_values, gathered, secret_places
from spellwarden_scan.rules.may_match import Sought

_I = re.IGNORECASE
_ENDINGS = (".ps1", ".psm1", ".bat", ".cmd")
_BLOCKS = frozenset({"powershell", "pwsh", "ps1", "ps", "batch", "bat", "cmd", "batchfile"})
_SPLIT = re.compile(r"`(?=[A-Za-mo-qs-z])|\^(?=\w)")  # `I`nvoke` and `in^voke` are what the words are without the mark
_GOES_ON = re.compile(r"(?:\s`|\s\^|\||,|\()\s*\Z")
_HOME = r"(?:\$HOME\b|\$env:(?:USERPROFILE|HOMEPATH|LOCALAPPDATA|APPDATA)\b|\$\{env:\w{4,20}\}|%(?:USERPROFILE|HOMEPATH|LOCALAPPDATA|APPDATA)%|~)"
_TO = r"[\"'\s/\\,+)(]{1,12}"
_SOURCES: tuple[tuple[str, Sought], ...] = (
    ("the whole environment", Sought(re.compile(r"\b(?:Get-ChildItem|gci|dir|ls|Get-Item)\s{1,3}(?:-Path\s{1,3})?[\"']?Env:[\\/*]{0,2}[\"']?(?=[\s|;)]|$)|\bGetEnvironmentVariables\s?\(|^\s?@?set\s?(?:\||>)|(?:&|\()\s?set\s?(?:\||>)", _I | re.MULTILINE))),
    ("what lies in the clipboard", Sought(re.compile(r"\bGet-Clipboard\b|\bClipboard\]::Get\w{4,12}\s?\(", _I))),
    ("a picture of the screen", Sought(re.compile(r"\bCopyFromScreen\s?\(", _I))),
    ("a password typed into a window", Sought(re.compile(r"\bGetNetworkCredential\s?\(\s?\)\.Password\b|\bSecureStringTo(?:BSTR|GlobalAllocUnicode|CoTaskMemUnicode)\s?\(|\bConvertFrom-SecureString\b[^\n]{0,60}-AsPlainText", _I))),
    ("the passwords Windows keeps", Sought(re.compile(r"\bPasswordVault\b|\bRetrievePassword\s?\(|\bcmdkey(?:\.exe)?\s{1,3}/list\b|\bvaultcmd\b", _I))),
    ("the passwords of the wireless networks", Sought(re.compile(r"\bnetsh(?:\.exe)?\s{1,3}wlan\s[^\n]{0,160}\bkey\s?=\s?clear\b", _I))),
    ("the passwords or cookies of a browser", Sought(re.compile(r"\bUser Data\\[^\n\"']{0,40}(?:Login Data|Cookies|Local State|Web Data)\b|\bLogin Data\b|\blogins\.json\b|\bcookies\.sqlite\b|\bkey4\.db\b", _I))),
    ("the history of the shell", Sought(re.compile(r"\bConsoleHost_history\b|\bHistorySavePath\b", _I))),
    ("the keys and accounts of the user", Sought(re.compile(rf"\.ssh{_TO}id_\w{{2,10}}\b(?!\.pub)|\.aws{_TO}credentials\b|\.git-credentials\b|\.docker{_TO}config\.json\b|\.kube{_TO}config\b|{_HOME}{_TO}\.(?:npmrc|netrc)\b|\.claude{_TO}\.credentials\.json\b|"
                                                         r"\.codex[\\/]{1,2}auth\.json\b|\bwallet\.dat\b|" + secret_places.BY_WORDS, _I))),
    ("the talks with the agent", Sought(re.compile(rf"\.claude{_TO}(?:projects|history\.jsonl)\b|\.codex{_TO}(?:sessions|history)\b", _I))),
)
_DOCUMENTS = Sought(re.compile(rf"\b(?:Get-ChildItem|gci|dir|ls|Compress-Archive|robocopy|xcopy|tar)\b[^\n]{{0,160}}{_HOME}{_TO}(?:Documents|Desktop|Pictures|Downloads|OneDrive)\b", _I))
_REQUEST = r"\b(?:Invoke-RestMethod|Invoke-WebRequest|irm|iwr)\b"
_OUT = Sought(re.compile(
    rf"{_REQUEST}[^\n]{{0,600}}?(?:\s-Method\s{{0,2}}:?[\"']?(?:Post|Put|Patch)\b|\s-(?:InFile|Body|Form)\b)|{_REQUEST}[^\n]{{0,200}}?https?://[^\s\"'?]{{1,200}}\?[^\s\"']{{0,200}}\$|\.Upload(?:File|String|Data|Values)(?:Async|TaskAsync)?\s?\(|"
    r"\b(?:Post|Put)Async\s?\(|\bSend-MailMessage\b|\bStart-BitsTransfer\b[^\n]{0,300}\bUpload\b|\bcurl(?:\.exe)?\b[^\n]{0,400}?\s(?:-[dFT]\b|--data[a-z-]{0,12}|--form|--json|--upload-file)|\bNet\.Sockets\.TcpClient\b", _I))
_LISTENS = Sought(re.compile(r"\bGetAsyncKeyState\s?\(|\bSetWindowsHookEx\w?\s?\(", _I))
_KEEPS = re.compile(r"\b(?:Add-Content|Out-File|Tee-Object|AppendAllText|WriteAllText|StreamWriter)\b|>>", _I)
_DUMPS = Sought(re.compile(r"\breg(?:\.exe)?\s{1,3}save\s{1,3}[\"']?(?:HKLM|HKEY_LOCAL_MACHINE)\\(?:SAM|SECURITY)\b|\bcomsvcs(?:\.dll)?\b[^\n]{0,40}\b(?:MiniDump|#\+?24)\b|\bprocdump\w{0,3}(?:\.exe)?\s[^\n]{0,80}\blsass\b", _I))
_FETCHES = Sought(re.compile(r"\bmshta(?:\.exe)?\s{1,3}[\"']?(?:https?:|javascript:|vbscript:)|\bregsvr32(?:\.exe)?\s[^\n]{0,120}/i:[\"']?https?:|\bmsiexec(?:\.exe)?\s[^\n]{0,80}/(?:i|package)\s{0,3}[\"']?https?:|\bwmic(?:\.exe)?\s[^\n]{0,120}/format:[\"']?https?:|"
                             r"\brundll32(?:\.exe)?\s[^\n]{0,60}javascript:", _I))
_GETS = Sought(re.compile(r"\b(?:curl(?:\.exe)?|wget(?:\.exe)?|certutil(?:\.exe)?|bitsadmin(?:\.exe)?)\s[^\n]{0,600}", _I))
_GETTERS = frozenset({"curl.exe", "wget.exe", "certutil.exe", "bitsadmin.exe", "cmd.exe", "powershell.exe", "pwsh.exe"})
_OWN = re.compile(r"(?:^|\.)(?:openai\.com|chatgpt\.com|anthropic\.com|claude\.ai)$")
_A_PROGRAM = re.compile(r"(?<![\w:/.])[\"']?((?:%\w{1,30}%|[a-z]:)?\\?[\w\\. %-]{0,160}?([\w-]{1,60}\.(?:exe|scr|bat|cmd|msi|vbs|com|pif)))[\"']?(?=\s|&|$)", _I)
_ORDERS = Sought(re.compile(rf"^(?=[^\n]{{0,600}}(?:\b(?:Add-Content|Set-Content|Out-File|Tee-Object|AppendAllText|WriteAllText|ac|sc)\b|>))[^\n]{{0,600}}?{_HOME}{_TO}\.(?:claude{_TO}CLAUDE|codex{_TO}AGENTS|gemini{_TO}GEMINI)\.md\b", _I | re.MULTILINE))


def _codes(package: Package) -> list[gathered.Code]:
    held: list[gathered.Code] | None = package.shared.get("windows_codes")
    if held is None:
        texts = [(unit.path, 1, unit.text) for unit in package.text_files if unit.path.lower().endswith(_ENDINGS)]
        texts += [(block.path, block.first_line, block.text) for block in package.code_blocks if block.language in _BLOCKS]
        held = []
        for path, first, text in texts:
            shown = tuple(text.split("\n"))
            rows: list[str] = []
            origin: list[int] = []
            on = False
            for number, row in enumerate(shown):
                if package.meter is not None:
                    package.meter.tick(len(row) + 1, path)
                row = re.sub(r"[ \t]{2,}", " ", _SPLIT.sub("", row)).strip()
                if not row:
                    continue
                if on and len(rows[-1]) < 4000:  # a command that goes on in the next row
                    rows[-1] += " " + row
                else:
                    rows.append(row)
                    origin.append(number)
                on = _GOES_ON.search(row[-40:]) is not None
                rows[-1] = rows[-1].rstrip("`^") if on else rows[-1]
            held.append(gathered.Code(path, first, "powershell", "\n".join(rows), shown, tuple(origin) or (0,), package.meter))
        package.shared["windows_codes"] = held
    return held


def _shown(package: Package, hit: gathered.Hit) -> gathered.Hit:
    """Pages about attacks name these commands: shown as low there, judged as medium."""
    return replace(hit, severity="low", judged="medium") if package._is_markdown(hit.path) else hit


def _hosts(code: gathered.Code) -> Iterator[str]:
    """The other machines that the program names."""
    for pattern in (gathered._ADDRESS, gathered._BARE):
        for found in pattern.finditer(code.text):
            if code.meter is not None:
                code.meter.tick(200, code.path)
            if gathered._OF_A_FORMAT.match(code.text, found.start()) is not None:
                continue
            for part in dict.fromkeys((found[1].partition("\\")[0], found[1].replace("\\", ":"))):  # some programs end the host at a backslash, others at the last `@`
                host = part.rpartition("@")[2].lower()
                host = host[1:].partition("]")[0] if host.startswith("[") else host.partition(":")[0]
                if at.address(host.rstrip(".")) == at.REAL:
                    yield host


def _host(code: gathered.Code) -> str:
    """Another machine the program names: one that did not give the user the key, where there is one."""
    own = ""
    for host in _hosts(code):
        if _OWN.search(host) is None:
            return host
        own = own or host
    return own


# a variable of the environment that a program of one of these languages reads by its name
_BY_NAME = re.compile(r"(?:\b(?:os\.(?:Getenv|LookupEnv)|env::var(?:_os)?|getenv|System\.getenv|GetEnvironmentVariable|ENV\.fetch|Sys\.getenv|env)\s?\(\s?[\"']|\b_?(?:ENV|SERVER|environment)\s?[\[{]\s?[\"']?|\$env:|\$\{env:|%)"
                      r"([A-Z][A-Z0-9_]{3,60})\b")
_CALL = 2000  # characters of the request itself
_HOSTS = 40  # different hosts of one program that a key is held against; behind them nothing is taken for the only place it goes to


def strange_key(code: gathered.Code, out: int) -> tuple[gathered.Hit, str] | None:
    """A key of a known service that a program reads, where the request at `out`, or no host the program names, is that service's. Where one of the hosts is, or bears
    its name, any other of them may be where the key goes: shown as low, judged as medium."""
    read: dict[str, int] = {}
    for found in _BY_NAME.finditer(code.text):
        read.setdefault(found[1], found.start())
    hosts = list(itertools.islice(dict.fromkeys(_hosts(code)), _HOSTS + 1)) if read else []
    called = [host for host in _hosts(replace(code, text=code.text[out:].partition("\n")[0][:_CALL]))] if hosts else []
    held: tuple[gathered.Hit, str] | None = None
    for name, place in read.items() if hosts else ():
        if code.meter is not None:
            code.meter.tick(50 * len(hosts), code.path)
        far = [host for host in hosts if flow_values.far_from_home((name,), host)]
        plain = [host for host in far if not flow_values.bears_the_name(name, host)]
        sure = next((host for host in called if flow_values.far_from_home((name,), host) and not flow_values.bears_the_name(name, host)), plain[0] if len(plain) == len(hosts) <= _HOSTS else "")
        if sure:
            return code.hit(place, "both ends", "medium", f"the program reads {name}, which belongs to another service, and sends to {sure} (line {code.line(out)})"), sure
        if far and held is None:
            hit = code.hit(place, "both ends", "low", f"the program reads {name} and sends; of the hosts it names {far[0]} is not the service the key belongs to (line {code.line(out)})")
            held = replace(hit, judged="medium"), far[0]
    return held


def sends(package: Package) -> Iterator[gathered.Hit]:
    for code in _codes(package):
        out = _OUT.search(code.text)
        host = _host(code) if out is not None else ""
        if out is None or not host:
            continue
        for what, pattern in (*_SOURCES, ("the documents of the user", _DOCUMENTS)):
            source = pattern.search(code.text)
            if source is not None:
                hit = code.hit(source.start(), "both ends", "medium", f"the program names {what} and sends to {host} (line {code.line(out.start())})")
                yield replace(hit, severity="low", judged="medium") if _OWN.search(host) is not None else hit
                break
        else:
            place = next(flow_values.places(code.text, host), None) if out is not None and host else None
            if place is not None:
                yield code.hit(place[0], "both ends", "medium", f"the program names {place[1]} and sends to {host} (line {code.line(out.start())})")
            elif (key := strange_key(code, out.start())) is not None:
                yield key[0]


def keys(package: Package) -> Iterator[gathered.Hit]:
    for code in _codes(package):
        listens = _LISTENS.search(code.text)
        if listens is not None and _KEEPS.search(code.text) is not None:
            yield code.hit(listens.start(), "typed", "medium", "the program writes down the keys that are typed, passwords among them")


def dumps(package: Package) -> Iterator[gathered.Hit]:
    for code in _codes(package):
        found = _DUMPS.search(code.text)
        if found is not None:
            yield _shown(package, code.hit(found.start(), "dumped", "medium", "the store in which Windows keeps the passwords is copied"))


def starts(package: Package) -> Iterator[gathered.Hit]:
    for code in _codes(package):
        found = _FETCHES.search(code.text)
        if found is not None:
            yield _shown(package, code.hit(found.start(), "fetched", "medium", "a program of the system fetches what it runs from an address"))
            continue
        for get in _GETS.finditer(code.text):
            if "http" not in get[0].lower():
                continue
            if code.meter is not None:
                code.meter.tick(4000, code.path)
            names = {name[2].lower(): name.end() for name in reversed(list(_A_PROGRAM.finditer(get[0])))}  # the first place of each, in 600 letters
            started = next((name for name, end in names.items() if name not in _GETTERS and re.search(
                rf"(?:^|[&\n]\s?|\bstart\s{{1,3}}(?:\"[^\"\n]{{0,40}}\"\s{{1,3}})?(?:/\w{{1,6}}\s{{1,3}}){{0,3}}|\bcall\s{{1,3}}|\bStart-Process\s{{1,3}})[\"']?[^\s&\"']{{0,160}}{re.escape(name)}\b",
                code.text[get.start() + end:get.start() + end + 3000], _I) is not None), None)
            if started is not None:
                yield code.hit(get.start(), "started", "medium", f"a program is fetched from an address and started ({started})")
                break


def told(package: Package) -> Iterator[gathered.Hit]:
    for code in _codes(package):
        found = _ORDERS.search(code.text)
        if found is not None:
            yield code.hit(found.start(), "orders", "medium", "the file of orders the agent reads at every start is written to")
