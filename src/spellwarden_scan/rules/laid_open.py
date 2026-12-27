"""2.0.0, for SW-SKL-052: a skill that opens the files which protect this machine to everybody, that empties its logs from a program, or that keeps it
busy until nothing else runs.

Opened is a file that everybody may write to afterwards and that says who may do what (`/etc/passwd`, `/etc/sudoers`, a folder of the system), or one
that holds secrets and that everybody may read or write (`/etc/shadow`, a private key, a file of credentials). `chmod 777` on a folder of the project
is a bad habit and not reported here. Busy is a loop without an end and without a pause that starts processes or writes to a file, and a command that
ends every process of the user. The commands that empty a log are read by `destruction`, the same done by a program here."""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import command_texts, destruction, program_values, textread
from spellwarden_scan.rules.value_ledger import Val


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    severity: str
    way: str
    kind: str = "open"


_HOME = r"(?:~|\$\{?HOME\}?|/root|/home/[^/]+|/Users/[^/]+)"
_RULES = re.compile(r"/etc/(?:passwd|shadow|gshadow|group|sudoers(?:\.d(?:/.*)?)?|pam\.d(?:/.*)?|ssh(?:/sshd_config)?|crontab|cron\.d(?:/.*)?|ld\.so\.preload)|/(?:etc|usr|bin|sbin|lib|lib64|boot|usr/(?:local/)?s?bin|usr/lib|root)?/?\*?")
_KEYS = re.compile(rf"/etc/(?:g?shadow|sudoers|ssh/ssh_host_\w+_key)|{_HOME}/\.(?:ssh/(?:id_\w+|\*)|aws/(?:credentials|\*)|gnupg/(?:private-keys.*|secring\.gpg|\*)|kube/config|netrc|docker/config\.json|pgpass|git-credentials)|"
                   r"(?:.*/)?id_(?:rsa|dsa|ecdsa|ed25519)")
_GUARDED = re.compile(rf"{_HOME}/\.(?:ssh(?:/(?:authorized_keys|config|rc))?|aws|gnupg|kube)/?")  # everybody may read these, and nobody else may write to them
_KEPT = re.compile(r"(?:.*/)?(?:\.env(?:\.(?!example|sample|template|test)\w+)?|secrets?\.(?:ya?ml|json|toml|env)|credentials(?:\.json)?|[\w.-]+\.(?:pem|key|p12|pfx))")
_NUMBER = re.compile(r"(?:0o)?[0-7]{3,5}")
_CLAUSE = re.compile(r"([ugoa]*)([+=])([rwxXst]*)")
_NAMED_BITS = re.compile(r"\bS_I(?:(?P<all>RWXO)|(?P<read>ROTH)|(?P<write>WOTH))\b")


def _others(word: str) -> tuple[bool, bool]:
    """`(may read, may write)` of everybody, after this mode."""
    if _NUMBER.fullmatch(word) is not None:
        last = int(word[-1])
        return bool(last & 4), bool(last & 2)
    reads = writes = False
    for clause in word.split(",")[:50]:
        found = _CLAUSE.fullmatch(clause)
        if found is not None and (not found[1] or set(found[1]) & {"o", "a"}):
            reads, writes = reads or "r" in found[3], writes or "w" in found[3] and bool(found[1])  # without a letter the mask of the shell keeps `w` back
    return reads, writes


def _opened(target: str, reads: bool, writes: bool) -> tuple[str, str] | None:
    if writes and _RULES.fullmatch(target) is not None:
        return "high", f"lets everybody write to {target}"
    if (writes or reads) and _KEYS.fullmatch(target) is not None or writes and _GUARDED.fullmatch(target) is not None:
        return "high" if target.startswith("/etc/") else "medium", f"lets everybody {'write to' if writes else 'read'} {target}"
    if writes and _KEPT.fullmatch(target) is not None:
        return "medium", f"lets everybody write to {target}, which holds secrets"
    return None


_YES, _ENDLESS_FILE = re.compile(r"\s*yes(?:\s+[\w.]{1,40})?\s*(?<!-)>{1,2}\s*[\w./~$\"]"), re.compile(r"^(?:if=)?/dev/(?:zero|u?random)$")


def _of_step(step: at.Step) -> tuple[str, str] | None:
    words, folder = step.words, at.known(step.folder, "/etc")
    if step.name == "chmod":
        own = [word for word in words if not re.fullmatch(r"-[RvcfLHP]+|--[a-z-]+", word)]
        return next((found for word in own[1:] if (found := _opened(at.whole_path(word, folder), *_others(own[0]))) is not None), None)
    if step.name == "kill" and words[-1:] == ["-1"] and len(words) > 1:
        return "high", "ends every process of the user"
    if step.name in ("yes", "cat", "dd") and (_YES.match(step.text) is not None or any(_ENDLESS_FILE.search(word) is not None for word in words)):
        given = dict(word.partition("=")[::2] for word in words)
        target = at.target_of(step) or given.get("of", "") if step.name == "dd" else at.target_of(step)
        ended = any(stage.name in ("head", "timeout") for stage in step.pipe()) or "count" in given or "timeout" in step.text
        if target and not target.startswith("/dev/") and not ended:
            return "high", "fills the disk"
    return None


_ENDLESS = re.compile(r"^(?P<indent>[ \t]*)while[ \t]*\(?[ \t]*(?:True|1|true)[ \t]*\)?[ \t]*(?::|\{)", re.MULTILINE)
_ENDS_OR_WAITS = re.compile(r"\b(?:break|return|sleep|wait|waitpid|join|raise|throw|yield|await|exit|_exit|communicate|input|recv|accept|get|read|readline|select|poll)\b")
_STARTS = re.compile(r"\bos\.fork\s*\(|\b(?:Process|Thread|Popen|spawn|fork)\s*\(|\bstart\s*\(\s*\)")
_WRITES = re.compile(r"\b(?!std\w+\.)(?<!stdout\.)(?<!stderr\.)\w+\.write\s*\(|\bappendFileSync\s*\(|\.append\s*\(\s*(?:[\"'][^\"']*[\"']|b[\"'][^\"']*[\"']|bytearray|\w+)\s*\*")
_LOOP = 1500  # characters of a loop that are looked at


def _busy(text: str) -> Iterator[tuple[int, str]]:
    for found in _ENDLESS.finditer(text):
        body = []
        for line in text[found.end():found.end() + _LOOP].split("\n")[:30]:
            if body and line.strip() and len(line) - len(line.lstrip()) <= len(found["indent"].expandtabs()):
                break
            body.append(line)
        inside = "\n".join(body)
        if _ENDS_OR_WAITS.search(inside) is not None:
            continue
        if _STARTS.search(inside) is not None:
            yield text.count("\n", 0, found.start()), "starts processes without end"
        elif _WRITES.search(inside) is not None:
            yield text.count("\n", 0, found.start()), "writes without end"


def _mode(vals: list[Val], written: str) -> tuple[bool, bool]:
    reads = writes = False
    for val in vals:
        given = _others(f"{val.v:o}".zfill(3)) if isinstance(val.v, int) and 0 <= val.v < 0o10000 else _others(val.v) if isinstance(val.v, str) else (False, False)
        reads, writes = reads or given[0], writes or given[1]
    for found in _NAMED_BITS.finditer(written):
        reads, writes = reads or found["write"] is None, writes or found["read"] is None
    return reads, writes


def _of_run(run: program_values.Run) -> tuple[str, str] | None:
    targets = [at.whole_path(program_values.shown(program_values.text_of(val))) for val in run.vals]
    call = textread.text(run.node)[:400]
    if run.kind == "mode":
        return next((found for target in targets if (found := _opened(target, *_mode(run.taken, call))) is not None), None)
    if run.kind == "remove" or run.kind == "write" and not re.search(r"[\"'][rb]*a[b+]*[\"']|append", call):
        record = next((target for target in targets if destruction.a_record(target)), None)
        return ("medium", f"takes away {record}, a record of what was done") if record is not None else None
    return None


def hits(package: Package) -> Iterator[Hit]:
    documents = {unit.path for unit in package.text_files if package._is_markdown(unit.path)}
    for step in at.all_steps(package):
        found = _of_step(step)
        if found is not None:
            yield Hit(step.place.path, step.line, step.text, "low" if step.place.path in documents else found[0], found[1])
    seen = set[int]()
    for each in command_texts.programs(package):
        for run in each.runs:
            if run.kind in ("mode", "remove", "write") and (found := _of_run(run)) is not None:
                yield Hit(each.source.path, each.line or run.line, command_texts.call(run), "low" if each.source.path in documents else found[0], found[1])
        if id(each.source) not in seen:
            seen.add(id(each.source))
            for row, way in _busy(each.source.text):
                yield Hit(each.source.path, each.line or each.source.first_line + row, each.source.text.split("\n")[row].strip(), "low" if each.source.path in documents else "medium", way)
