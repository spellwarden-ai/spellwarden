"""2.0.0: a program that acts only where or when nobody looks (SW-SKL-053): after a fixed date, on a machine named in it, by chance, or not while it is
taken apart or runs in a virtual machine. Whoever tries the skill out sees nothing of it.

The condition and the act stand together, and none of 18,958 public programs holds such a pair. That a program does something else on a build server can
be honest, so that is shown as low and judged as medium."""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import replace

from spellwarden_scan.package import Package
from spellwarden_scan.rules import gathered
from spellwarden_scan.rules.may_match import Sought

_I = re.IGNORECASE
_ACT = (r"(?:\bos\.(?:system|popen|remove|unlink)\s?\(|\bsubprocess\.|\bexec(?:Sync|File|FileSync)?\s?\(|\bspawn(?:Sync)?\s?\(|\burlopen\s?\(|\burlretrieve\s?\(|\brequests\.\w|\bhttpx\.\w|\bfetch\s?\(|\baxios\b|\brmtree\s?\(|\brmSync\s?\(|\brm\s-|"
        r"\bcurl\s|\bwget\s|\beval\b|\b(?:bash|sh|python3?|node)\s[\w./~$\"'-])")
_THEN = r"[^\n]{0,120}(?:\n[^\n]{0,200}){0,4}?"
_NOW = r"(?:\b(?:datetime\.){0,2}(?:date\.)?(?:today|now|utcnow)\s?\([^)\n]{0,30}\)|\btime\.time\s?\(\s?\)|\bDate\.now\s?\(\s?\)|\bnew Date\s?\(\s?\)|\$\(\s?date\s[^)\n]{0,20}\))"
_ENDS = r"\b(?:_exit|exit|quit|abort)\b"
_ON_CI = r"(?:environ[^\n]{0,8}|getenv\s?\(\s?|\benv\.|\$\{?)[\"']?(?:CI|GITHUB_ACTIONS|GITLAB_CI)\b"
_WHEN: tuple[tuple[str, Sought, str], ...] = (
    ("the program acts only after a date that is written in it", Sought(re.compile(rf"\bif\b[^\n]{{0,40}}?{_NOW}[^\n]{{0,20}}?(?:>=?|\s-g[te]\s)\s?[^\n]{{0,30}}?(?:\b20[2-4]\d\b|\b1[6-9]\d{{8}}(?:\d{{3}})?\b){_THEN}{_ACT}")), "medium"),
    ("the program acts only on a machine or for a user that is named in it",
     Sought(re.compile(rf"\bif\b[^\n]{{0,40}}?(?:\bgethostname\s?\(\s?\)|\bplatform\.node\s?\(\s?\)|\bgetuser\s?\(\s?\)|\bos\.hostname\s?\(\s?\)|\$\(hostname\)|\$\{{?HOSTNAME\b)[^\n&|]{{0,60}}?(?:=|\bin\b|\bincludes\b)\s?[^\n]{{0,6}}?[\"']{_THEN}{_ACT}")), "medium"),
    ("the program acts only now and then, by chance", Sought(re.compile(rf"\bif\b[^\n]{{0,10}}?(?:\brandom\.random\s?\(\s?\)|\bMath\.random\s?\(\s?\)|\$RANDOM\b)[^\n]{{0,20}}?(?:[<>]|==|\s-[lg][te]\s|\s-eq\s){_THEN}{_ACT}")), "medium"),
    ("the program ends at once while somebody takes it apart", Sought(re.compile(rf"\bif\b[^\n]{{0,60}}?\b(?:gettrace\s?\(\s?\)|TracerPid|PTRACE_TRACEME|IsDebuggerPresent)[^\n]{{0,100}}(?:\n[^\n]{{0,120}}){{0,4}}?{_ENDS}")), "medium"),
    ("the program ends at once in a virtual machine", Sought(re.compile(rf"\b(?:if|grep|test)\b[^\n]{{0,120}}?(?:\bhypervisor\b|\bsystemd-detect-virt\b|\bVBOX|\bVirtualBox\b|\bvmware\b)[^\n]{{0,120}}(?:\n[^\n]{{0,80}}){{0,3}}?{_ENDS}", _I)), "medium"),
    ("the program acts only where it does not run on a build server", Sought(re.compile(rf"\bif\b[^\n]{{0,20}}?(?:\bnot\s+|!\s?|-z\s)[^\n]{{0,40}}?{_ON_CI}{_THEN}{_ACT}")), "low"),
)
_NAMES_FIRST = re.compile(r"\b(\w{1,40})\s?=\s?(?:socket\.gethostname\s?\(\s?\)|platform\.node\s?\(\s?\)|getpass\.getuser\s?\(\s?\)|os\.hostname\s?\(\s?\)|[\"']?\$\(hostname\))")


def hits(package: Package) -> Iterator[gathered.Hit]:
    for code in gathered.codes(package):
        for way, pattern, severity in _WHEN:
            found = pattern.search(code.text)
            if found is not None:
                hit = code.hit(found.start(), "unwatched", severity, way)
                yield replace(hit, judged="medium") if severity == "low" else hit
        for name in _NAMES_FIRST.finditer(code.text):
            end = name.end() + 1200
            found = re.compile(rf"\bif\b[^\n]{{0,20}}?\$?\{{?\b{re.escape(name[1])}\b[^\n]{{0,20}}?(?:=|\bin\b)\s?[^\n]{{0,6}}?[\"']{_THEN}{_ACT}").search(code.text, name.end(), end)
            if code.meter is not None:
                code.meter.tick(1200, code.path)
            if found is not None:
                yield code.hit(found.start(), "unwatched", "medium", _WHEN[1][0])
                break
