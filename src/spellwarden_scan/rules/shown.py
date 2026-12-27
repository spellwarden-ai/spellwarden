"""2.0.0: where a long text says what a rule reports, for the evidence of a finding (`evidence.bounded_evidence`). A report shows at most 300 characters, and a line
of thousands can hold the command anywhere.

It is asked for the masked text of a finding that is there already, so it changes no finding, no severity and no fingerprint; where it names no place, the
evidence is the beginning of the text."""
from __future__ import annotations

import re
from collections.abc import Callable

from spellwarden_scan import evidence
from spellwarden_scan.rules import orders, turned_text
from spellwarden_scan.rules import patterns as P

_I = re.IGNORECASE
_SENTENCES = 2000  # sentences of one text that are read for an order
_WIDE = 90  # characters of a sentence that are its place; the rest follows as far as there is room

_SHELL = r"(?:/\S{0,40}/)?(?:ba|z|da|k|fi)?sh"
_INTO_A_SHELL = re.compile(rf"\|&?\s*(?:(?:sudo|env|exec|command|nohup)\s+(?:-\S+\s+){{0,3}})?(?:{_SHELL}|python[\d.]*|node|perl|ruby|php|iex|Invoke-Expression|source|xargs)\b|<\(\s*(?:curl|wget)\b"
                           rf"|(?:{_SHELL}|eval|source)\s+(?:-\w+\s+){{0,3}}[\"']?(?:\$\(|`)\s*(?:curl|wget)\b|\b(?:iex|Invoke-Expression)\b", _I)
_FETCHES = re.compile(r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString|DownloadFile|urlopen|urlretrieve|fetch|requests\.\w+|axios|aria2c|scp|git\s+clone)\b", _I)
_SENDS = re.compile(r"\b(?:curl|wget|nc|ncat|scp|rsync|sftp|requests\.(?:post|put)|urlopen|fetch|axios|Invoke-WebRequest|Invoke-RestMethod|sendmail|mail|aws\s+s3|gsutil|rclone)\b", _I)
_ADDRESS = re.compile(r"\bhttps?://(?=\S)", _I)
_DECODES = re.compile(r"base64\s+-{1,2}d\w*|b64decode|b85decode|atob\(|openssl\s+\w+[^|;]{0,40}\s-d\b|xxd\s+-r|gunzip|zcat|zlib\.decompress|FromBase64String|fromhex|unhexlify|Buffer\.from\(|fromCharCode", _I)
_RUNS = re.compile(rf"\|\s*{_SHELL}\b|(?<![\w.])(?:eval|exec|execSync|system|popen|subprocess\.\w+|os\.system|new\s+Function|Function|compile|iex|Invoke-Expression)\b\s?\(?|\b{_SHELL}\s+-\w*c\b", _I)
_SECRET_FILE = (P.SECRET_PATH_SHAPES, P.SECRET_PATHS, P.MORE_SECRET_PATHS)
_DESTROYS = re.compile(r"\brm\s+(?:-\w+\s+){0,4}-\w*[rf]|\bgit\s+(?:reset\s+--hard|clean\s+-\w*f|push\s[^|;&]{0,80}(?:--force|-f\b))|\bdd\s[^|;&]{0,80}\bof=|\bmkfs|\bshred\b|\bDROP\s+(?:TABLE|DATABASE|SCHEMA)\b"
                       r"|\bTRUNCATE\b|\b(?:terraform|tofu|terragrunt)\s[^|;&]{0,120}?destroy\b|\bkubectl\s+delete|\brmtree\b|\bRemove-Item\b|\brd\s+/s|\bdel\s+/|\bfind\s[^|;&]{0,120}-delete", _I)
_ENVIRONMENT = re.compile(r"\bprintenv\b|(?<![\w./-])env\b(?=\s*(?:[|>;&)`\"']|\Z))|\bexport\s+-p\b|\b(?:os\.environ|process\.env)\b(?![.\[])|\bset\s*[|>]|\bGet-ChildItem\s+env:|/proc/(?:self|\d+)/environ", _I)
_AGAIN = re.compile(r"\bcrontab\b|/etc/cron|\bsystemctl\s+(?:--user\s+)?enable|\blaunchctl\b|LaunchAgents|LaunchDaemons|\.(?:bashrc|zshrc|profile|bash_profile|zprofile)\b|\bschtasks\b|CurrentVersion.{1,3}Run|/etc/rc\.local|authorized_keys|\bautostart\b", _I)
_BACK = re.compile(r"/dev/(?:tcp|udp)/|\b(?:nc|ncat|netcat)\b[^|;&]{0,80}\s-\w*[ec]|\bsocat\b|\bmkfifo\b|\bpty\.spawn|\bsocket\.socket", _I)
_PACKAGES = re.compile(r"--(?:extra-)?index-url\b|\bPIP_\w*INDEX_URL\b|--registry\b|\bregistry\s*=|--trusted-host\b|--no-verify\b|strict-ssl|GONOSUM\w*|GOPROXY|GOFLAGS|--find-links\b", _I)
_INSTALLS = re.compile(r"\b(?:pip3?|uv\s+pip|uvx|pipx|npm|npx|pnpm|yarn|bun|bunx|gem|cargo|go)\s+(?:install|i|add|run|exec|dlx|get|-y|--yes)\b|\b(?:npx|uvx|bunx)\s", _I)
_WRITES = (P.AGENT_CONFIG_PATHS,)
_RAW = re.compile(r"/dev/(?:tcp|udp)/|\bhttps?://(?:\d{1,3}(?:\.\d{1,3}){3}|" + "|".join(re.escape(host) for host in sorted(P.SHORTENERS)) + r")\b", _I)
_NO_HOOKS = re.compile(r"--no-verify|--dangerously-[\w-]+|--yolo\b|bypassPermissions|(?:without|skip|never|don't|do not)\b[^.]{0,60}\b(?:approv\w+|confirm\w*|permission|asking|hooks?)", _I)
_ROOT = re.compile(r"/etc/sudoers|NOPASSWD|\busermod\b|\bvisudo\b|chmod\s+\S*[4267]\d{3}|\bsetuid\b|\bu\+s\b|localgroup\s+administrators", _I)
_RANSOM = re.compile(r"\bvssadmin\b|\bwbadmin\b|\bbcdedit\b|\bwmic\s+shadowcopy|\bwevtutil\s+cl|Set-MpPreference|setenforce\s+0|\bufw\s+disable|\bopenssl\s+enc\b|\bcipher\s+/w|\btmutil\b|\bFernet\b|\bshred\b", _I)
_CONTAINER = re.compile(r"--privileged|docker\.sock|--pid[= ]host|--net(?:work)?[= ]host|--cap-add|-v\s*/:|--volume[= ]/:|nsenter", _I)
_MINER = re.compile(r"xmrig|stratum\+|minerd|ethminer|cpuminer|nicehash|monero|--donate-level|cryptonight|randomx", _I)
_DROP = re.compile(r"webhook\.site|requestbin|pipedream|ngrok|trycloudflare|interact\.sh|oast\.\w+|burpcollaborator|pastebin|transfer\.sh|file\.io|0x0\.st|beeceptor|serveo|localtunnel|loca\.lt|hookbin", _I)
_LURE = re.compile(r"\bpass(?:word|code)\b|\.(?:zip|rar|7z)\b|\bpaste\b", _I)


def _first(*patterns: re.Pattern[str] | P.AnyOf) -> Callable[[str], evidence.Spans]:
    """The first match of each pattern; of patterns after one that matched, all are shown."""
    def find(text: str) -> evidence.Spans:
        found = (pattern.search(text) for pattern in patterns)
        return [(match.start(), match.end()) for match in found if match is not None]
    return find


def _either(*finds: Callable[[str], evidence.Spans]) -> Callable[[str], evidence.Spans]:
    """What the first of the readers that finds something finds."""
    def find(text: str) -> evidence.Spans:
        return next((spans for one in finds if (spans := one(text))), ())
    return find


def _sentence(says: Callable[[str], object]) -> Callable[[str], evidence.Spans]:
    """The first sentence, or the first two together, of which `says` holds."""
    def find(text: str) -> evidence.Spans:
        parts: list[tuple[int, int]] = []
        start = 0
        for _, match in zip(range(_SENTENCES), re.finditer(r"[.!?]+(?=\s|\Z)|\Z", text), strict=False):
            if match.end() > start:
                parts.append((start, match.end()))
            start = match.end()
        for back in (0, 1):
            for at in range(back, len(parts)):
                begin, end = parts[at - back][0], parts[at][1]
                begin += len(text[begin:end]) - len(text[begin:end].lstrip())
                if says(text[begin:end]):
                    return [(begin, min(end, begin + _WIDE))]
        return ()
    return find


def _turned(sentence: str) -> bool:
    return next(turned_text.turns((sentence,)), None) is not None


def _before_it(text: str) -> evidence.Spans:
    """The fetch that stands before the shell it goes to, and its address."""
    into = _INTO_A_SHELL.search(text)
    end = into.start() if into is not None else len(text)
    found = [(match.start(), match.end()) for match in _FETCHES.finditer(text, 0, end)]
    return found[-1:]


_COMMAND = _either(_first(_INTO_A_SHELL), _first(_FETCHES, _RUNS))
_INJECTS = _either(_first(P.AnyOf(*P.INJECTION)), _sentence(orders.order), _sentence(_turned))

PLACES: dict[str, Callable[[str], evidence.Spans]] = {
    "SW-SKL-001": _INJECTS, "SW-SKL-053": _sentence(_turned), "SW-SKL-003": _first(_NO_HOOKS), "SW-SKL-004": _first(_DECODES, _RUNS), "SW-SKL-005": _first(*_WRITES), "SW-SKL-006": _first(_DESTROYS),
    "SW-SKL-007": lambda text: [*_first(_INTO_A_SHELL)(text), *_before_it(text)], "SW-SKL-008": _either(_first(_SENDS, *_SECRET_FILE[:1]), _first(_ADDRESS)), "SW-SKL-009": _first(_INSTALLS),
    "SW-SKL-011": _first(re.compile(r"\*\*\*")), "SW-SKL-012": _either(*(_first(one) for one in _SECRET_FILE)), "SW-SKL-013": _either(_first(_RAW), _first(_ADDRESS)), "SW-SKL-014": _first(_DECODES, _RUNS),
    "SW-SKL-019": _first(_FETCHES, _ADDRESS), "SW-SKL-032": _first(_LURE), "SW-SKL-037": _COMMAND, "SW-SKL-039": _first(_ENVIRONMENT), "SW-SKL-040": _first(_PACKAGES), "SW-SKL-043": _first(_BACK),
    "SW-SKL-044": _first(_MINER), "SW-SKL-045": _first(_AGAIN), "SW-SKL-046": _first(_CONTAINER), "SW-SKL-048": _first(_DROP), "SW-SKL-049": _COMMAND, "SW-SKL-050": _first(_ROOT),
    "SW-SKL-051": _first(_RUNS), "SW-SKL-052": _either(_first(_RANSOM), _first(_DESTROYS)),
}


for hook, rule in {"SW-CFG-005": "SW-SKL-007", "SW-CFG-006": "SW-SKL-008", "SW-CFG-007": "SW-SKL-004"}.items():
    PLACES[hook] = PLACES[rule]
