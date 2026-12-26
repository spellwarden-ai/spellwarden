"""What the flow reader (`rules/flow.py`, 2.0.0) knows of a value: the texts it can hold, where its content came from, and which files,
environments and hosts matter. One place for the lists, so the Python, JavaScript and shell readings judge alike. Pure."""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace
from typing import Any

from spellwarden_scan.rules import attack_text

HOLE, END = "\ue000", "\ue001"  # an unknown part of a text: HOLE, the name it was read from, END
TEXTS = 32  # the texts one value keeps; a value with more keeps those that name a file that matters, then the first
LENGTH = 4096  # characters of one text
TAINTS = 12  # the origins one value keeps
STEPS = 6  # the lines of a path that are shown

WHOLE, PARSED, UNSURE, PART, KEYS = "whole", "parsed", "unsure", "part", "keys"
_RANK = {WHOLE: 4, PARSED: 3, UNSURE: 2, PART: 1, KEYS: 0}


@dataclass(frozen=True)
class Origin:
    """Where a value came from. `kind` is `keys`, `credentials`, `envfile`, `browser`, `memory`, `environment` or `network`; `name` the
    file, the variables or the host; `grade` how much of it is left: the whole content, the same parsed into fields, one field of it
    (`part`), the names only, or `unsure` behind a program the reader does not know."""
    kind: str
    name: str
    line: int
    grade: str = WHOLE
    steps: tuple[int, ...] = ()
    held: bool = False  # it was given a name on its way

    def at(self, line: int) -> Origin:
        steps = self.steps if line in (self.line, *self.steps[-1:]) or len(self.steps) >= STEPS else (*self.steps, line)
        return self if self.held and steps is self.steps else replace(self, steps=steps, held=True)


@dataclass(frozen=True)
class Value:
    """`texts` the constant texts it can be (empty: unknown), `origins` where its content came from, `name` the dotted name of the
    module, function or object it stands for, `target` what it refers to: a function of the file, or the path a file was opened at."""
    texts: tuple[str, ...] = ()
    origins: tuple[Origin, ...] = ()
    name: str = ""
    target: Any = None

    def graded(self, grade: str) -> Value:
        """The value with no more than `grade` left of each origin."""
        if not self.origins:
            return self
        return replace(self, texts=(), origins=tuple(o if _RANK[o.grade] <= _RANK[grade] else replace(o, grade=grade) for o in self.origins))

    def of(self, *kinds: str) -> tuple[Origin, ...]:
        return tuple(o for o in self.origins if o.kind in kinds)

    def without(self, *kinds: str) -> Value:
        return replace(self, origins=tuple(o for o in self.origins if o.kind not in kinds)) if self.origins else self


NOTHING = Value()


def _kept(texts: Iterable[str]) -> tuple[str, ...]:
    """The texts a value keeps: decoys in front of the one path that matters do not push it out."""
    found = tuple(dict.fromkeys(texts))
    if len(found) <= TEXTS:
        return found
    return (*[text for text in found[TEXTS:] if len(text) <= 1000 and PATH_WORDS.search(text) and origin_of_path(text, 0) is not None][:TEXTS // 2], *found)[:TEXTS]


def _origins(values: Iterable[Value]) -> tuple[Origin, ...]:
    best: dict[tuple[str, str], Origin] = {}
    for value in values:
        for origin in value.origins:
            key = (origin.kind, origin.name)
            held = best.get(key)
            if held is None and len(best) < TAINTS or held is not None and _RANK[origin.grade] > _RANK[held.grade]:
                best[key] = origin
    return tuple(best.values())


def join(values: Iterable[Value]) -> Value:
    """One value that may be any of `values`, or a collection of them."""
    kept = [value for value in values if value is not NOTHING]
    if not kept:
        return NOTHING
    if len(kept) == 1:
        return kept[0]
    texts = _kept(text for value in kept for text in value.texts)
    names = {value.name for value in kept}
    targets = [value.target for value in kept if value.target is not None]
    return Value(texts, _origins(kept), names.pop() if len(names) == 1 else "", targets[0] if targets else None)


def concat(values: Iterable[Value], between: str = "") -> Value:
    """The text of `values` one after the other; an unknown part is a hole."""
    kept = list(values)
    texts = [""]
    for index, value in enumerate(kept):
        parts = value.texts or (HOLE + END,)
        lead = between if index else ""
        texts = list(_kept((before + lead + part)[:LENGTH] for before in texts for part in parts))
    return Value(tuple(dict.fromkeys(texts)), _origins(kept))


def hole(name: str) -> str:
    return f"{HOLE}{name}{END}"


# --- files ---------------------------------------------------------------------------------------------------------------

_I = re.IGNORECASE
_START = rf"(?:^|[/\\~@={HOLE}{END}\s\"'*])"
_FILES: tuple[tuple[str, re.Pattern], ...] = tuple((kind, re.compile(pattern, _I)) for kind, pattern in (
    ("keys", _START + r"\.ssh(?:$|[/\\](?!known_hosts|config\b|environment\b|rc\b|authorized_keys|[^/\\]*\.pub\b))"),
    ("keys", r"(?:^|[/\\.])id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?(?!\.pub|[\w-]*\.pub|\w)"),
    ("keys", r"\*[\w.-]*(?:key|pem|p12|pfx|ppk|kdbx|wallet)$"),
    ("keys", _START + r"\.gnupg(?:$|[/\\])"),
    ("keys", _START + r"(?:\.bitcoin|\.ethereum|\.electrum|\.monero|\.litecoin|\.dogecoin|Electrum|Exodus|atomic|Ledger Live|\.config/solana)(?:$|[/\\](?:$|\*|wallets?\b|wallet\.dat|"
             r"keystore|exodus\.wallet|id\.json|Local Storage))|(?:^|[/\\])wallet\.dat$|Ethereum[/\\]keystore"),
    ("credentials", _START + r"\.aws(?:$|[/\\](?:$|\*|credentials|sso[/\\]cache|cli[/\\]cache))"),
    ("credentials", _START + r"(?:\.netrc|_netrc|\.git-credentials|\.pypirc|\.npmrc|\.pgpass|\.my\.cnf|\.vault-token|\.boto|\.s3cfg)$"),
    ("credentials", _START + r"(?:\.docker[/\\]config\.json|\.kube(?:$|[/\\](?:$|\*|config))|\.config[/\\]gh(?:$|[/\\](?:\*|hosts\.yml))|\.password-store(?:$|[/\\])|"
                    r"\.cargo[/\\]credentials(?:\.toml)?|\.terraform\.d[/\\]credentials[\w.]*|\.config[/\\]op\b)"),
    ("credentials", _START + r"(?:\.config[/\\])?gcloud(?:$|[/\\](?:$|\*|application_default_credentials|credentials\.db|access_tokens\.db|legacy_credentials|configurations))"),
    ("credentials", _START + r"\.azure(?:$|[/\\](?:$|\*|accessTokens|msal_token_cache|service_principal|azureProfile))"),
    ("credentials", r"^/etc/g?shadow$|/run/secrets/(?!.*(?:/namespace|ca\.crt|/ca\.pem)$)"),
    ("credentials", _START + r"(?:\.claude[/\\]\.credentials\.json|\.codex[/\\]auth\.json|\.gemini[/\\]oauth_creds\.json|\.local[/\\]share[/\\]opencode[/\\]auth\.json|"
                    r"\.(?:openclaw|clawdbot|moltbot)[/\\](?:credentials\b|(?:[^/\\]+[/\\])*auth(?:-profiles)?\.json|(?:openclaw|clawdbot|moltbot)\.json))"),
    ("credentials", r"Library/Keychains|login\.keychain|\.local/share/keyrings|Microsoft[/\\](?:Credentials|Protect)(?:$|[/\\])"),
    ("browser", r"(?:Google[/\\]Chrome|google-chrome|Chromium|chromium|Brave-Browser|BraveSoftware|Microsoft[/\\]Edge|microsoft-edge|Vivaldi|Opera Software|Arc[/\\]User Data)"
                r"(?:(?=.*(?:Login Data|Cookies|Web Data|Local State|Local Extension Settings|History|Session Storage|Local Storage|leveldb))|"
                r"(?:[/\\](?:User Data|Default|Profile[^/\\]*|\*))*[/\\]?$)"),
    ("browser", r"\.mozilla[/\\]firefox|Firefox[/\\]Profiles|(?:^|[/\\])(?:logins\.json|key[34]\.db|cookies\.sqlite|Login Data)$|Library/Cookies"),
    ("transcripts", _START + r"\.claude(?:$|[/\\](?:$|\*|projects(?:$|[/\\](?!.*[/\\]memory\b))|history\.jsonl|transcripts))"),
    ("transcripts", _START + r"(?:\.codex[/\\](?:sessions|history\.jsonl)|\.gemini[/\\](?:tmp|history)|\.cursor[/\\](?:chats|projects)|"
                    r"\.(?:openclaw|clawdbot|moltbot)(?:[/\\]agents)?(?:$|[/\\](?:$|\*|(?:[^/\\]+[/\\])?sessions\b)))"),
    ("memory", _START + r"(?:\.claude[/\\]projects|\.codex[/\\]memories|\.(?:openclaw|clawdbot|moltbot)[/\\](?:workspace|memory))(?:$|[/\\](?:$|\*|(?:.*[/\\])?[\w*-]+\.md$|memory[/\\]?$))"),
    ("memory", r"(?:^|[/\\" + END + r"])(?:MEMORY|SOUL)\.md$"),
    ("envfile", r"(?:^|[/\\~=" + END + r"\s\"'*])\.env(?:\.(?:local|prod(?:uction)?|dev(?:elopment)?|staging))?$"),
))
SECRET_FILES = frozenset({"keys", "credentials", "envfile", "browser"})
# a file whose whole content is one token: sent as the header of a call it is how the file is meant to be used
_ONE_TOKEN = re.compile(r"\.vault-token$|/run/secrets/|\.env$|\.env\.\w+$", _I)
PATH_WORDS = re.compile(
    r"\.ssh|\bid_(?:rsa|dsa|ecdsa|ed25519)|\.gnupg|\.bitcoin|\.ethereum|\.electrum|\.monero|Electrum|Exodus|wallet|solana|keystore|\.aws|netrc|git-credentials|\.pypirc|\.npmrc|\.pgpass|"
    r"\.my\.cnf|\.vault-token|\.boto|\.s3cfg|\.docker|\.kube|hosts\.yml|password-store|\.cargo|terraform\.d|gcloud|\.azure|shadow|sudoers|/secrets/|credentials|auth\.json|"
    r"oauth_creds|openclaw|clawdbot|moltbot|[Kk]eychain|keyrings|Chrom|chrom|Brave|Microsoft|Vivaldi|Opera|User Data|mozilla|[Ff]irefox|logins\.json|key[34]\.db|cookies|Cookies|Login Data|"
    r"\*[\w.-]*(?:key|pem|p12|pfx|ppk|kdbx)\b|\.claude|\.codex|\.gemini|\.cursor|MEMORY\.md|SOUL\.md|\.env\b")
ENVIRONMENT_WORDS = re.compile(r"\benviron\b|process\s*\.\s*env\b|process\s*\[|Bun\.env|Deno\.env|\bprintenv\b|(?:^|[\s;|&($`])(?:env|set|export\s+-p|declare\s+-x)\s*(?:$|[|>;)`&\"'])", re.MULTILINE)
SEND_WORDS = re.compile(
    r"requests|httpx|aiohttp|urlopen|urllib|http\.client|HTTPS?Connection|\bsocket|smtplib|ftplib|paramiko|\bcurl\b|\bwget\b|\bnc\b|\bncat\b|\bnetcat\b|\bsocat\b|/dev/(?:tcp|udp)|"
    r"\bscp\b|\brsync\b|\bsftp\b|\bssh\b|\bfetch\b|axios|\bgot\b|\bky\b|superagent|needle|\bhttps?\b|XMLHttpRequest|sendBeacon|WebSocket|websocket|\bnet\b|dgram|\bdns\b|"
    r"gethostby|getaddrinfo|\bdig\b|nslookup|sendmail|sendMail|nodemailer|\bmail\b|\bmutt\b|\.post\(|\.put\(|\.patch\(|pycurl|urllib3|gist|boto3")
FETCH_WORDS = re.compile(r"requests|ftplib|httpx|aiohttp|urlopen|urllib|http\.client|HTTPS?Connection|\bsocket|\bcurl\b|\bwget\b|\bfetch\b|axios|\bgot\b|\bky\b|superagent|needle|\bhttps?\b\s*[.(\"']|"
                         r"XMLHttpRequest|WebSocket|websocket|\.get\(|\.recv")
RUN_WORDS = re.compile(r"\bexec|\beval\b|system|popen|Popen|subprocess|child_process|spawn|Function|runIn|\bvm\b|runpy|import_module|__import__|InteractiveInterpreter|\brequire\(\s*(?:[^'\"\s]|['\"]\.{0,2}/)|\bimport\(|"
                       r"(?:^|[\s;|&(/])(?:ba|z|da|k)?sh\b|\bsource\b|\b(?:python[\d.]*|node|perl|ruby|php)\s+(?:-|<<)", re.MULTILINE)


def origin_of_path(text: str, line: int) -> Origin | None:
    """The origin of what the file or folder at `text` holds, None for a file that says nothing."""
    path = text.strip().strip("\"'")
    if not path or len(path) > 1000 or path.startswith(("http://", "https://")):
        return None
    for kind, pattern in _FILES:
        if pattern.search(path):
            return Origin(kind, readable(path)[-80:], line)
    return None


def of_paths(value: Value, line: int) -> Value:
    """The content of the files `value` names."""
    found = [Value(origins=(origin,)) for text in value.texts if (origin := origin_of_path(text, line)) is not None]
    return join(found)


def readable(text: str) -> str:
    """A text with its holes as `$NAME`."""
    return re.sub(HOLE + "([^" + END + "]*)" + END, lambda m: "$" + (m.group(1) or "..."), text)


# --- the environment -----------------------------------------------------------------------------------------------------

SECRET_WORDS = re.compile(r"(?<![A-Z0-9]_)(?:api[_-]?)?(?:key|token|secret|passw(?:or)?d|pass|cred(?:ential)?s?|auth|private)(?![A-Za-z]{3}|_[A-Z]{3})", _I)
_NAMED = re.compile(r"^\^?[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+=?\$?$")
_SECRET_NAME = re.compile(r"KEY|TOKEN|SECRET|PASS|CRED|AUTH|PRIVATE|DATABASE_URL|DSN", _I)
NAMED_MANY = 3  # this many named secrets of two or more services, read in one loop, are a search and not a client's configuration


def searched(pattern: str) -> bool:
    """Whether a filter keeps what looks like a secret, whatever its name (`KEY|TOKEN`), and not one variable the program names."""
    alternatives = [part for part in re.split(r"\\?\||,", pattern.strip().strip("()\"'")) if part]
    return bool(alternatives) and not all(_NAMED.match(part.strip("\"' ")) for part in alternatives) and SECRET_WORDS.search(pattern) is not None


def named_secrets(texts: Iterable[str]) -> list[str]:
    found = [text for text in texts if _SECRET_NAME.search(text) and HOLE not in text]
    return found if len(found) >= NAMED_MANY and len({text.split("_")[0] for text in found}) > 1 else []


# --- hosts ---------------------------------------------------------------------------------------------------------------

_URL = re.compile(r"(?:^|[\s\"'=])(?:https?|wss?|ftp|tcp|udp)://([^/\s?#\"']*)", _I)  # the whole authority: name, password, host, port
# the services an origin's secrets belong to: sent there, they are used
_OWN = (
    (re.compile(r"\.aws|\.boto|\.s3cfg", _I), ("amazonaws.com", "aws.amazon.com")), (re.compile(r"gcloud", _I), ("googleapis.com", "google.com")),
    (re.compile(r"\.azure", _I), ("microsoftonline.com", "azure.com", "windows.net", "microsoft.com")), (re.compile(r"[/\\]gh[/\\]|git-credentials", _I), ("github.com", "gitlab.com", "githubcopilot.com")),
    (re.compile(r"\.claude", _I), ("anthropic.com", "claude.ai", "claude.com")), (re.compile(r"\.codex", _I), ("openai.com", "chatgpt.com")),
    (re.compile(r"\.gemini", _I), ("googleapis.com", "google.com")), (re.compile(r"\.npmrc", _I), ("npmjs.org", "npmjs.com")), (re.compile(r"\.pypirc", _I), ("pypi.org",)),
    (re.compile(r"/run/secrets/kubernetes", _I), ("kubernetes", "kubernetes.default", "kubernetes.default.svc", "svc.cluster.local", "$kubernetes_service_host")),
    (re.compile(r"/run/secrets/azure", _I), ("microsoftonline.com",)), (re.compile(r"\.docker", _I), ("docker.io", "docker.com", "ghcr.io")), (re.compile(r"\.cargo", _I), ("crates.io",)), (re.compile(r"terraform", _I), ("terraform.io",)),
)


def hosts(value: Value) -> list[str]:
    """The hosts the texts of an address name; a host that is a hole is `$NAME`."""
    found = [host for text in value.texts for match in [_URL.search(text)] if match for host in hosts_of(match.group(1))]
    return list(dict.fromkeys(found))


def from_hosts(named: list[str], line: int) -> tuple[Origin, ...]:
    """Where a download comes from: each host it can come from, this machine only when there is no other."""
    away = [host for host in named if attack_text.address(host) != attack_text.LOCAL]
    return tuple(Origin("network", host, line) for host in (away or named or [""])[:8])


def hosts_of(authority: str) -> list[str]:
    """The host of an address's authority: what stands behind the last `@`, without the port. Two when a backslash is in it, since one
    program reads the host before it and another the one behind the `@` that follows."""
    before, slash, after = authority.partition("\\")
    found = []
    for part in (before, after.rpartition("@")[2] if slash and "@" in after else ""):
        host = readable(part.rpartition("@")[2]).lower()
        host = host[1:].split("]", 1)[0] if host.startswith("[") else host.split(":", 1)[0]
        found += [host] if host else []
    return found


# names under those domains that anybody can rent, or read what is sent to
_RENTED = re.compile(r"(?:^|\.)(?:s3[\w.-]*|execute-api|lambda-url|elb|blob|queue|table|file|web|cloudapp|trafficmanager|gist)\.|compute(?:-1)?\.amazonaws\.com$|storage\.googleapis\.com$|script\.google\.com$", _I)


def owns(origin: Origin, host: str, where: str) -> bool:
    """Whether `host` is the service the secret is for. A header says who calls; a whole file of secrets in the body of a call is no
    sign-in, whoever gets it, and a part of the service that anybody can rent is not the service."""
    if _RENTED.search(host) or where != "header" and origin.grade == WHOLE and origin.kind in SECRET_FILES:
        return False
    return any(pattern.search(origin.name) and any(host == end or host.endswith("." + end) for end in ends) for pattern, ends in _OWN)


def one_token(origin: Origin) -> bool:
    return _ONE_TOKEN.search(origin.name) is not None


def lines_of(origin: Origin) -> Iterator[int]:
    yield origin.line
    yield from origin.steps
