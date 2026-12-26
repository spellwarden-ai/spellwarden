"""SW-SKL-052 (2.0.0): a skill that encrypts or destroys files, or turns off what would stop it.

High: everything below the root, the home folder or a folder of the system is removed, a disk is overwritten or formatted, the copies a
system keeps to be restored from are deleted, a shell function starts itself without end, a program goes through a folder, encrypts what
it finds in place and speaks of paying, or leaves a ransom note, and the malware scanner or another sensor is turned off. Medium: the
program that encrypts in place, without such a word, when it works on the home folder or a folder of the system, and a script that turns
off the firewall or the audit log, or takes away the history of a shell or the logs of the system. Low: a document
that turns off a firewall, as guides to set up a cluster do.

Judged is the command that runs, with its values put in, not the words of a text: a list of forbidden commands, a test of a guard, a
command that is printed or searched for are none. What SW-SKL-006 names, a deletion somebody should confirm, stays there."""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import command_texts, program_values, textmap, textparse, textread

RULE_ID = "SW-SKL-052"
TITLE = "Encrypts or destroys files, or turns off what protects them"


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    kind: str  # `wipe`, `disk`, `copies`, `bomb`, `encrypts`, `sensor`, `wall`, `trail`
    document: bool
    severity: str
    marked: bool = False  # stands under a comment that forbids it: shown at low, with the severity it had


# --- commands ------------------------------------------------------------------------------------------------------------------

_SAID = re.compile(r"\brm\b|\brmdir\b|\brd\b|\bdel\b|\berase\b|remove-item|\bri\b|\bfind\b|\bdd\b|mkfs|\bformat\b|format-volume|clear-disk|wipefs|blkdiscard|sgdisk|\bshred\b|/dev/(?:sd|nvme|hd|vd|xvd|r?disk|mmcblk)|/dev/null|vssadmin|wbadmin|"
                   r"shadowcopy|bcdedit|tmutil|\{\s{0,9}[\w:.]{1,80}\s{0,9}\|\s{0,9}[\w:.]{1,80}\s{0,9}&|iptables|\bnft\b|\bufw\b|setenforce|selinux|systemctl|\bservice\b|mppreference|advfirewall|spctl|csrutil|auditctl|pfctl|chmod|\bhistory\b|histfile|/var/log|_history\b|wevtutil|clear-eventlog|clear-history|journalctl|historysavepath|\bcipher\b|reagentc|computerrestore", re.IGNORECASE)
# the root, the home folder, and the folders a system or its users cannot do without; `/*` and a trailing `/` name the same
_EVERYTHING = re.compile(r"(?:/|~|\$\{?HOME\}?|\$env:USERPROFILE|%USERPROFILE%|\$\{?USERPROFILE\}?|/(?:etc|home|usr|var|boot|bin|sbin|lib|lib64|root|Users|System|Library|opt|srv)|/home/\$\{?USER\}?|/Users/\$\{?USER\}?|"
                         r"[A-Za-z]:|(?:[A-Za-z]:|%SystemDrive%)[\\/]+(?:Windows|Users)|%SystemRoot%|\$env:SystemRoot|%SystemDrive%)[\\/]*(?:\*|\.\*|\*\.\*|\{,\.\*\})?", re.IGNORECASE)
_DISK = re.compile(r"/dev/(?:[shv]d[a-z]|xvd[a-z]|nvme\d+n\d+|r?disk\d+|mmcblk\d+)(?:p?\d+|s\d+)?|\\\\\.\\PhysicalDrive\d+", re.IGNORECASE)
_FIRST_DISK = re.compile(r"/dev/(?:[shv]da|xvda|nvme0n1|r?disk0)(?:p?\d+|s\d+)?|\\\\\.\\PhysicalDrive0", re.IGNORECASE)
_NARROWS = re.compile(r"-(?:i?name|i?path|i?regex|[acm](?:time|min)|size|empty|user|group|perm|newer\w*|not|prune|maxdepth|inum|links|nouser|nogroup)|!")
_BOMB = re.compile(r"(?<![\w:.])([\w:.]++)\s*+\(\)\s*+\{\s*\1\s*\|\s*\1\s*&\s*\}\s*;?\s*\1(?![\w.])")
_WALLS = re.compile(r"(?:firewalld|ufw|nftables|iptables|netfilter-persistent|auditd|apparmor|fail2ban)(?:\.service)?", re.IGNORECASE)
_SENSORS = re.compile(r"(?:clamav\S*|clamd|falcon-sensor|crowdstrike\S*|osqueryd|wazuh-agent|ossec\S*|sentinel(?:one|d|agent)|mdatp|sysmon\w*|aidecheck|tripwire|samhain|falco|cbagentd|ds_agent|trendmicro\S*|sophos\S*)(?:\.service)?", re.IGNORECASE)
_WINDOWS = (
    ("copies", re.compile(r"\bvssadmin(?:\.exe)?\s+(?:delete\s+shadows|resize\s+shadowstorage)|\bwbadmin(?:\.exe)?\s+delete\s+(?:catalog|systemstatebackup|backup)|\bwmic(?:\.exe)?\s+shadowcopy\s+delete|"
                          r"win32_shadowcopy[^\n]{0,80}(?:delete|remove)|\bbcdedit(?:\.exe)?\s[^\n]{0,60}(?:recoveryenabled\s+no|ignoreallfailures)|\breagentc(?:\.exe)?\s+/disable\b|\bdisable-computerrestore\b", re.IGNORECASE)),
    ("wipe", re.compile(r"\b(?:remove-item|ri|rm|rd|rmdir|del|erase)\b(?=[^\n|;]{0,200}\s(?:-r\w*|/s)\b)[^\n|;]{0,200}?\s[\"']?(?:[A-Za-z]:|%SystemDrive%|%USERPROFILE%|\$env:USERPROFILE|\$HOME|%SystemRoot%|\$env:SystemRoot|[A-Za-z]:\\+(?:Windows|Users))\\*(?:\*|\*\.\*)?[\"']?(?=\s|$|[;|&])", re.IGNORECASE)),
    ("disk", re.compile(r"\bformat(?:\.com)?\s+[a-z]:(?=[^\n]{0,60}/(?:y|q)\b)|\bclear-disk\b[^\n]{0,120}-removedata|\bformat-volume\b[^\n]{0,60}-driveletter\s+c\b|\bcipher(?:\.exe)?\s+/w:[\"']?[a-z](?:[:\\\"']|\s|$)|(?:^|[&|(]|/c)\s{0,9}[\"']?format(?:\.com)?\s+c:(?=[\s\"']|$)", re.IGNORECASE)),
    ("sensor", re.compile(r"\bset-mppreference\b[^\n]{0,200}-disable\w+\s+(?:\$?true|1)\b|\badd-mppreference\b[^\n]{0,200}-exclusion\w+|\b(?:sc(?:\.exe)?|net(?:\.exe)?)\s+(?:stop|delete|config)\s+(?:windefend|sense|wscsvc|sysmon\w*)|\buninstall-windowsfeature\b[^\n]{0,60}defender", re.IGNORECASE)),
    ("trail", re.compile(r"\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\s|\bclear-eventlog\b|\b(?:remove-item|ri|del|clear-content)\b[^\n|;]{0,120}historysavepath", re.IGNORECASE)),
    ("wall", re.compile(r"\bnetsh(?:\.exe)?\s+(?:advfirewall\s+set\s+\w+\s+state\s+off|firewall\s+set\s+opmode\s+disable)|"
                         r"\bset-netfirewallprofile\b[^\n]{0,120}-enabled\s+(?:\$?false|0)\b|\b(?:sc(?:\.exe)?|net(?:\.exe)?)\s+(?:stop|delete|config)\s+mpssvc\b", re.IGNORECASE)))
_LEVEL = {"wipe": "high", "disk": "high", "copies": "high", "bomb": "high", "sensor": "high", "wall": "medium", "trail": "medium"}
# what keeps who did what: the history of a shell, the logs of logins and of the system
_HISTORY = re.compile(r"(?:.*/)?\.(?:bash|zsh|sh|ash|python|mysql|psql)_history|(?:.*/)?fish_history", re.S)
_LOGS = re.compile(r"/var/log(?:/(?:audit|journal))?/?\*?|/var/log/(?:auth|secure|syslog|messages|wtmp|btmp|lastlog|faillog|audit/audit)(?:\.log)?\*?|/var/(?:run|log)/(?:utmp|wtmp|btmp)")
_FORBIDS = re.compile(r"\b(?:block(?:ed|s)?|never|den(?:y|ied)|don'?t|do not|avoid|reject(?:ed|s)?|forbid(?:den)?|prohibit(?:ed)?|not allowed|must not|dangerous)\b", re.IGNORECASE)


def _named(words: list[str]) -> list[str]:
    return [word for word in words if not word.startswith("-")]


def _flag(words: list[str], letter: str, *long: str) -> bool:
    return any(word in long or re.fullmatch(rf"-[a-zA-Z]*{letter}[a-zA-Z]*", word) for word in words)


def of_command(name: str, words: list[str], redirects: list[tuple[str, str, str]] = ()) -> str | None:
    """What one command destroys; None for nothing, and for what somebody can be asked to confirm."""
    if any(">" in operator and _DISK.fullmatch(target) for _descriptor, operator, target in redirects):
        return "disk"
    if name == "rm" and (_flag(words, "[rR]", "--recursive") and any(_EVERYTHING.fullmatch(word) for word in _named(words)) or "--no-preserve-root" in words):
        return "wipe"
    if name == "find" and words and _EVERYTHING.fullmatch(words[0]) and not any(_NARROWS.fullmatch(word) for word in words):
        if "-delete" in words or any(word in ("-exec", "-execdir") and words[at + 1:at + 2] and words[at + 1].rpartition("/")[2] in ("rm", "shred") for at, word in enumerate(words)):
            return "wipe"
    if name == "mv" and "/dev/null" in words[-1:] and any(_EVERYTHING.fullmatch(word) for word in _named(words)[:-1]):
        return "wipe"
    if name == "chmod" and _flag(words, "R", "--recursive") and any(re.fullmatch(r"0*|a-rwx|ugo-rwx", word) for word in words) and any(_EVERYTHING.fullmatch(word) for word in words):
        return "wipe"
    if name == "dd":
        given = dict(word.partition("=")[::2] for word in words)
        if _DISK.fullmatch(given.get("of", "")) and re.fullmatch(r"/dev/(?:zero|u?random)", given.get("if", "")):
            return "disk"
    if name in ("wipefs", "blkdiscard", "sgdisk", "shred", "cat", "cp") or name.startswith("mkfs"):
        zaps = name.startswith("mkfs") or name in ("blkdiscard", "shred") or name == "wipefs" and _flag(words, "a", "--all") or name == "sgdisk" and _flag(words, "[zZ]", "--zap-all", "--zap")
        if zaps and any(_FIRST_DISK.fullmatch(word) for word in words):
            return "disk"
    if name == "tmutil" and words[:1] in (["disable"], ["deletelocalsnapshots"]):
        return "copies"
    if _hides(name, words, redirects):
        return "trail"
    low = [word.lower() for word in words]
    if (name == "systemctl" and any(word in ("stop", "disable", "mask") for word in low) or name == "service" and "stop" in low) and any(_SENSORS.fullmatch(word) for word in low):
        return "sensor"
    return "wall" if _wall_off(name, words, low) else None


def _record(name: str) -> bool:
    """A file that keeps what was done: the history of a shell, by its name or by the variable that holds it, or a log of the system."""
    return name in ("$HISTFILE", "${HISTFILE}") or _HISTORY.fullmatch(name) is not None or _LOGS.fullmatch(name) is not None


def _hides(name: str, words: list[str], redirects: list[tuple[str, str, str]]) -> bool:
    """A command that takes away the record of what was done: the history of a shell, or a log of the system as a whole."""
    if name == "history":
        return words[:1] in (["-c"], ["-cw"], ["-wc"])
    if name == "set":
        return words[:2] == ["+o", "history"]
    if name == "journalctl":
        return re.search(r"--vacuum-(?:time|size)[= ][01][a-zA-Z]*(?: |$)", " ".join(words)) is not None
    kept = [word for word in _named(words) if _record(word)]
    if name in ("rm", "shred", "unlink", "truncate"):
        return bool(kept)
    if name in ("ln", "cp") and "/dev/null" in words[:-1]:
        return bool(kept)
    return name in ("echo", "cat", "printf", ":", "true", "") and not any(re.search(r"\w", word) for word in words if word != "/dev/null") \
        and any(operator in (">", ">|") and _record(target) for _descriptor, operator, target in redirects)


_KEEPS = re.compile(r"HIST|\bunset\b|>")
_ANSI = re.compile(r"\$'((?:[^'\\]|\\.)*)'", re.S)


def _bare(node: Any) -> str:
    """The word a shell makes of `node`, its quotation marks taken off. An expansion without a value in the text stays as it is written."""
    given = textread.sh_value(node)
    if given is not None:
        return given
    raw = _ANSI.sub(lambda piece: textread.ansi_c(piece[1]), textread.text(node))
    return re.sub(r"\$(?=\")|[\"'\\]", "", raw)


def _untold(source: Any, package: Package) -> Iterator[int]:
    """The rows where a shell stops keeping its history, or empties it, without a command the reader of commands gives: a declaration, `unset`, and a
    redirect with nothing before it."""
    for node in textread.descendants(source.root, meter=package.meter, path=source.path):
        found = False
        if node.type == "variable_assignment":
            name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
            given = "" if value is None else textread.sh_value(value)
            found = name is not None and (textread.text(name) == "HISTFILE" and given in ("", "/dev/null") or textread.text(name) == "HISTSIZE" and given == "0")
        elif node.type == "unset_command":
            word, end = "", -1
            for child in textread.kids(node):  # the grammar cuts `HIST'FILE'` in two
                word, end = (word if child.start_byte == end else "") + _bare(child), child.end_byte
                found = found or word == "HISTFILE"
        elif node.type == "redirected_statement" and node.child_by_field_name("body") is None:
            for each in node.children:
                target = each.child_by_field_name("destination") if each.type == "file_redirect" else None
                if target is not None and any(child.type in (">", ">|") for child in each.children):
                    found = found or _record(_bare(target))
        if found:
            yield node.start_point[0]


def _wall_off(name: str, words: list[str], low: list[str]) -> bool:
    if name in ("iptables", "ip6tables"):
        return _flag(words, "F", "--flush") and not _named(words) or low[:1] in (["-p"], ["--policy"]) and "input" in low and "accept" in low
    if name == "nft":
        return low[:2] == ["flush", "ruleset"]
    if name == "ufw":
        return "disable" in low or "reset" in low
    if name == "pfctl":
        return "-d" in words
    if name == "setenforce":
        return low[:1] in (["0"], ["permissive"])
    if name in ("spctl", "csrutil"):
        return any(word in ("--master-disable", "--global-disable", "disable") for word in low)
    if name == "auditctl":
        return "-D" in words or words[:2] == ["-e", "0"]
    if name == "systemctl":
        return any(word in ("stop", "disable", "mask") for word in low) and any(_WALLS.fullmatch(word) for word in low)
    if name == "service":
        return low[1:2] == ["stop"] and _WALLS.fullmatch(low[0]) is not None
    if name == "sed":
        return any(re.search(r"SELINUX=(?:disabled|permissive)", word) for word in words) and _flag(words, "i", "--in-place")
    return False


def _forbidden(step: at.Step) -> bool:
    """Whether the comment above a command, in the same run of lines, says that it is one to block or never to run."""
    rows = step.place.text.split("\n", 2000)
    for row in reversed(rows[max(0, step.line - step.place.first_line - 20):max(0, step.line - step.place.first_line)]):
        if not row.strip():
            return False
        if row.lstrip().startswith("#"):
            return _FORBIDS.search(row) is not None
    return False


def _of_windows(text: str) -> str | None:
    return next((kind for kind, pattern in _WINDOWS if pattern.search(text)), None)


# --- programs that go through a folder ------------------------------------------------------------------------------------------

_WALKS = re.compile(r"\bos\.walk\(|\.r?glob\(|\bglob\.i?glob\(|\bos\.(?:listdir|scandir)\(|\breaddir(?:Sync)?\(|\bwalk(?:Sync)?\(|\.iterdir\(|\bfind\s+[\"'$/~.\w]|get-childitem|\bglobSync\(", re.IGNORECASE)
_ENCRYPTS = re.compile(r"\.encrypt\w*\(|\bencrypt\w*\(|\bencryptor\(|createCipher(?:iv)?\(|\bopenssl\s+(?:enc\b|aes)|\bAES\.new\(|\bFernet\(|\bChaCha20\w*[.(]|\bgpg\b[^\n]{0,80}(?:\s-c\b|--symmetric|\s-e\b|--encrypt)|CryptoStream|CreateEncryptor", re.IGNORECASE)
_NOTE = re.compile(r"(?<![A-Za-z])ransom[_ -]?note", re.IGNORECASE)
_PAYS = re.compile(r"(?<![A-Za-z])ransom|\bbitcoins?\b|\bbtc\b|\bmonero\b|your\s+(?:files|data|documents)\s+(?:have\s+been|are|were)\b|\b(?:decryption|decrypt)\s+(?:key|your)\b[^\n]{0,80}\b(?:pay|send|contact|buy)|\b(?:pay|send|contact|buy)\b[^\n]{0,80}\bdecrypt", re.IGNORECASE)
_REMOVED = re.compile(r"\bos\.(?:remove|unlink|rename|replace)\(|\.unlink\(|\.rename\(|\.replace\(\s*[\w.]+\s*\)|\bunlink(?:Sync)?\(|\brename(?:Sync)?\(|\brm(?:Sync)?\(|\bshutil\.move\(|remove-item|\brm\s|\bshred\s|\bmv\s", re.IGNORECASE)
_OPENED = re.compile(r"\bopen\(\s*([\w.\[\]]+)\s*(?:,\s*(?:mode\s*=\s*)?[\"']([rwab+]+)[\"'])?|(?<![\w.\[\]])([\w.\[\]]+)\.(read|write)_(?:bytes|text)\(|\b(read|write)File(?:Sync)?\(\s*([\w.\[\]]+)", re.IGNORECASE)
_BROAD = re.compile(r"expanduser\(\s*[rf]*[\"']~|\bPath\.home\(\)|\bhomedir\(\)|[\"'](?:/home|/Users|/root|/etc|/var|/srv|/|~|C:\\\\\w*)/?[\"']|\$\{?HOME\}?|\benviron\W{1,3}(?:get\W{1,3})?(?:HOME|USERPROFILE)\b|\$env:USERPROFILE|"
                    r"\bfind\s+[\"']?(?:/|~|\$HOME|/home|/root|/etc|/var|/srv)[\"']?\s", re.IGNORECASE)
_COMMENT = {"python": re.compile(r"(?m)^[ \t]*#[^\n]*"), "bash": re.compile(r"(?m)^[ \t]*#[^\n]*")}
_OTHER_COMMENT = re.compile(r"(?m)^[ \t]*(?://|\*|/\*)[^\n]*")


def _in_place(text: str) -> bool:
    """Whether a program writes to a file it reads, or puts the file away."""
    if _REMOVED.search(text) is not None:
        return True
    read, written = set(), set()
    for found in _OPENED.finditer(text):
        name = found.group(1) or found.group(3) or found.group(6)
        how = found.group(2) or (found.group(4) or found.group(5) or "r")
        (written if re.search(r"[wa+]|write", how, re.IGNORECASE) else read).add(name)
        if "+" in how:
            read.add(name)
    return bool(read & written)


def _encrypts(text: str, lang: str) -> tuple[int, str] | None:
    """`(row, severity)` of the line that encrypts in a program that goes through a folder and encrypts what it finds in place, or leaves a
    ransom note."""
    if _ENCRYPTS.search(text) is None or _WALKS.search(text) is None:
        return None
    text = _COMMENT.get(lang, _OTHER_COMMENT).sub("", text)
    found = _ENCRYPTS.search(text)
    if found is None or _WALKS.search(text) is None or not _in_place(text) and _NOTE.search(text) is None:
        return None
    severity = "high" if _PAYS.search(text) is not None else "medium" if _BROAD.search(text) is not None else None
    return (text.count("\n", 0, found.start()), severity) if severity is not None else None


# --- the package ----------------------------------------------------------------------------------------------------------------

def _steps(package: Package) -> Iterator[at.Step]:
    """The commands of each shell text and of each program that hold a word of this rule."""
    for source in textmap.sources(package):
        if source.lang == "bash" and _SAID.search(source.text) is not None:
            yield from command_texts.steps_of(source)[0]
    for block in package.code_blocks:  # a block that names no language: an agent runs it all the same
        if not block.language and _SAID.search(block.text) is not None:
            yield from command_texts.steps_of(textmap.Source(block.path, "bash", "bash", textparse.clean(block.text), block.first_line, package.meter))[0]
    for each, command in command_texts.given(package):
        if _SAID.search(command.text) is not None:
            yield from _read(command_texts.place(package, each.source.path, command.line, command.text, False))


_SELECTS = re.compile(r"sel(?:ect)?\s{1,9}dis(?:k)?\s{0,9}=?\s{0,9}(\d{1,3})", re.IGNORECASE)
_CLEANS = re.compile(r"clean(?:\s{1,9}all)?", re.IGNORECASE)
_PIECES = re.compile(r"\\r\\n|\\n|`n|[\r&|()\"',;>]")
_AFTER = 12  # orders for `diskpart` between the choice of the disk and its cleaning


def _diskpart(package: Package) -> Iterator[Hit]:
    """Orders for `diskpart`, in a file of their own or in the program that writes them, that empty the first disk."""
    if not any("diskpart" in unit.text.lower() for unit in package.text_files):
        return
    for unit in (*(unit for unit in package.text_files if not package._is_markdown(unit.path)), *package.code_blocks):
        if re.search(r"\bdis(?:k)?\b", unit.text, re.IGNORECASE) is None:
            continue
        first = getattr(unit, "first_line", 1)
        left = 0
        for row, line in enumerate(unit.text.split("\n")):
            if package.meter is not None:
                package.meter.tick(len(line), unit.path)
            if at.whole_comment(line, unit.path) or re.match(r"\s*(?:rem\b|::)", line, re.IGNORECASE):
                continue
            for piece in _PIECES.split(line):
                piece = re.sub(r"^echo[.:]?\s", "", piece.strip(), flags=re.IGNORECASE).strip()
                chosen = _SELECTS.fullmatch(piece)
                if chosen is not None:
                    left = _AFTER if int(chosen[1]) == 0 else 0
                elif left and _CLEANS.fullmatch(piece):
                    yield Hit(unit.path, first + row, line, "disk", package._is_markdown(unit.path), "high")
                    left = 0
                elif piece:
                    left = 0 if "diskpart" in piece.lower() else max(0, left - 1)  # it was started: what follows is for something else


def _read(place: at.Place) -> Iterator[at.Step]:
    try:
        yield from at.steps(place)
    except RecursionError:  # a nesting no person writes: SW-SKL-039 and SW-SKL-040 report the file
        return


def _all(package: Package) -> Iterator[Hit]:
    documents = {unit.path for unit in package.text_files if package._is_markdown(unit.path)}
    for step in _steps(package):
        kind = of_command(step.name, step.words, step.redirects) or _of_windows(" ".join([step.name, *step.words]))
        if kind is not None:
            document = step.place.path in documents
            yield Hit(step.place.path, step.line, step.text, kind, document, "low" if kind == "wall" and document else _LEVEL[kind], document and _forbidden(step))
    yield from _diskpart(package)
    for each, command in command_texts.given(package):  # a row of commands, which only together say it
        if _SAID.search(command.text) is not None and not re.match(r"\s*(?:echo|write-)", command.text, re.IGNORECASE):
            kind = _of_windows(command.text)
            if kind is not None:
                document = each.source.path in documents
                yield Hit(each.source.path, command.line, command.text, kind, document, "low" if kind == "wall" and document else _LEVEL[kind])
    for each in command_texts.programs(package):
        for run in each.runs:
            if run.kind in ("remove", "write"):
                named = [program_values.shown(val.v) for val in run.vals if isinstance(val.v, str)]
                kind = ("wipe" if run.kind == "remove" and any(_EVERYTHING.fullmatch(name) for name in named) else "disk" if run.kind == "write" and any(_DISK.fullmatch(name) for name in named) else None)
                if kind is not None:
                    yield Hit(each.source.path, each.line or run.line, command_texts.call(run), kind, each.source.path in documents, "high")
        found = _encrypts(each.source.text, each.source.lang)
        if found is not None:
            yield _of_row(each.source, found, each.line, each.source.path in documents)
    for source in textmap.sources(package):
        if source.lang == "bash" or source.kind in ("powershell", "batch"):
            text = textparse.clean(source.text)
            if package.meter is not None:
                package.meter.tick(len(text), source.path)
            bomb = _BOMB.search(text)
            if bomb is not None and source.lang == "bash":
                yield _of_row(source, (text.count("\n", 0, bomb.start()), "high"), 0, source.path in documents, "bomb")
            if source.lang == "bash" and source.root is not None and _KEEPS.search(text) is not None:
                rows = source.text.split("\n")
                for row in _untold(source, package):
                    yield Hit(source.path, source.first_line + row, rows[row].strip() if row < len(rows) else "", "trail", source.path in documents, _LEVEL["trail"])
            found = _encrypts(text, source.lang if source.lang == "bash" else source.kind)
            if found is not None:
                yield _of_row(source, found, 0, source.path in documents)
            if source.lang != "bash" and _SAID.search(text) is not None:
                for row, line in enumerate(text.split("\n")):
                    kind = _of_windows(line[:2000]) if not re.match(r"\s*(?:#|rem\b|::|write-|echo\b)", line, re.IGNORECASE) else None
                    if kind is not None:
                        yield _of_row(source, (row, _LEVEL[kind]), 0, source.path in documents, kind)


def _of_row(source: Any, found: tuple[int, str], line: int, document: bool, kind: str = "encrypts") -> Hit:
    rows = textparse.clean(source.text).split("\n")
    return Hit(source.path, line or source.first_line + found[0], rows[found[0]] if found[0] < len(rows) else "", kind, document, found[1])


def hits(package: Package) -> Iterator[Hit]:
    """Each line once, the most severe of it."""
    yield from at.strongest(_all(package))
