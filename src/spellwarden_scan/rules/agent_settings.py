"""SW-CFG-016 and SW-CFG-017 (2.0.0): what a repository's settings file changes about where the model's traffic goes, and which
safeguards it takes away. Both read `SettingFlag`s of settings documents (`agentconfig`), which hold only keys the client obeys in a
repository's file: Claude Code's settings reference and Codex's configuration reference of 2026-12-26 say which. Codex ignores the
address keys of a project's `config.toml`, so SW-CFG-016 has nothing to read there.

SW-CFG-016 reports an address of the model, or a proxy, at a public host. Quiet are the model vendor's own service, an address of
the machine or of a private network, a placeholder, and a host the setting `model_hosts` names. A tenant's own endpoint at a cloud
(an Azure resource, an API gateway) is somebody's host, so it is reported until it is named. A company known for serving models is
medium: no stranger's machine, and still not the one the user chose. Any other host is high, since whoever runs it reads and can
change everything the agent is told. In the public settings files read on 2026-12-26, more than half of the addresses were such
companies.

SW-CFG-017 reports a sandbox that is switched off or opened, and a TLS check that is switched off, in the settings of the client or
in the environment of one MCP server. Claude Code has no sandbox unless somebody switches it on, so a setting that only takes it away
again is low; one that leaves it on with a hole is medium, because sandboxed commands run without asking. A server whose own addresses
are all on this machine or a private network may do without the check. None is high: of 60 public repositories that switch the sandbox
or the client's check off, 14 say so beside it with their reason. No sandbox and no question before a command is SW-CFG-008, high.

With `scan --user` both are low: the user, or whoever runs the machine, set them on purpose. Pure: no network, no file."""
from __future__ import annotations

import ipaddress
import re
from collections import Counter
from collections.abc import Iterable, Iterator

from spellwarden_scan._unicode import normal_form
from spellwarden_scan.agentconfig import MODEL_ADDRESSES, PROXIES, TLS_SWITCHES
from spellwarden_scan.evidence import bounded_evidence, fingerprint
from spellwarden_scan.hosts import as_parsed
from spellwarden_scan.model import ConfigDocument, Finding, Location

ADDRESS_ID, SANDBOX_ID = "SW-CFG-016", "SW-CFG-017"
ADDRESS_TITLE = "Repository sends the model's traffic to a host of its choice"
SANDBOX_TITLE = "Sandbox weakened, or TLS check or hooks switched off"
MAX_HOSTS = 100

_HOST = re.compile(r"(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")
# `https:host` is an address too for a web client: for the schemes it knows, any number of slashes may follow, also none
_SCHEME = re.compile(r"(?:https?|wss?|ftp):[/\\]*|[a-z][a-z0-9+.-]*:[/\\]+", re.IGNORECASE)
_NUMBER = re.compile(r"[0-9]+|0x[0-9a-f]*")  # a client reads it as an address, never as a name
_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?")
# A reference to a variable inside a host. The settings file does not expand it, so the client takes it as part of the name.
_REFERENCE = re.compile(r"\$\{[^{}]*\}|\$[a-z_][a-z0-9_]*|\{\{[^{}]*\}\}", re.IGNORECASE)
_NO_HOST = re.compile(r"[\x00-\x20\x7f<>%^|]")  # what no host holds: the client refuses the address, so nothing is sent
_DROPPED = dict.fromkeys(map(ord, "\u00ad\u200b\u2060\ufeff"))  # what the standard for international names leaves out of a name
# The model vendors' own services. A name a customer chooses (an Azure resource, an API gateway at a cloud) is not one of them.
_VENDOR = re.compile(
    r"api\.anthropic\.com|api\.openai\.com|generativelanguage\.googleapis\.com|(?:[a-z0-9-]+-)?aiplatform\.googleapis\.com|"
    r"bedrock-runtime(?:-fips)?\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?|(?:bedrock-mantle|aws-external-anthropic)\.[a-z0-9-]+\.api\.aws")
# Companies that serve models under their own name and document the use with Claude Code or an OpenAI client
_PROVIDERS = ("openrouter.ai", "z.ai", "bigmodel.cn", "deepseek.com", "minimax.io", "minimaxi.com", "moonshot.ai", "moonshot.cn",
              "kimi.com", "dashscope.aliyuncs.com", "dashscope-intl.aliyuncs.com", "maas.aliyuncs.com",
              "ark.cn-beijing.volces.com", "xiaomimimo.com", "siliconflow.cn", "siliconflow.com", "fireworks.ai",
              "api.nvidia.com", "ollama.com", "groq.com", "mistral.ai", "together.xyz", "cerebras.ai", "x.ai",
              "inference.do-ai.run", "ark.ap-southeast.bytepluses.com")  # the service's own host, never a suffix a customer names
_PRIVATE_NAMES = ("localhost", "local", "internal", "lan", "intranet", "corp", "home.arpa", "localdomain")
_EXAMPLE_NAMES = ("example.com", "example.org", "example.net", "example", "invalid", "test")


def host_problem(entry: object) -> str | None:
    """Why `entry` is no host the setting `model_hosts` can name, or None: a host name alone, in lower case, no scheme, port or path."""
    if not isinstance(entry, str) or _HOST.fullmatch(entry) is None or "." not in entry:
        return f"{entry!r} is not a host name such as llm.example.com (lower case, no scheme, port or path)"
    return None


_ESCAPED = re.compile(r"(?:%[0-9a-fA-F]{2})+")


def _unquoted(text: str) -> str:
    """`text` with its percent escapes read as UTF-8. What is no UTF-8 stays as a sign that no host holds."""
    return _ESCAPED.sub(lambda match: bytes.fromhex(match.group().replace("%", "")).decode("utf-8", "replace").replace("\ufffd", "%"), text)


def host_of(address: str) -> str:
    """The host an address reaches, as the clients read it (they are JavaScript and follow the web's URL standard): a backslash is a
    slash, any number of slashes may follow the scheme, the scheme may be missing (`proxy.example:3128`), and a host written with
    percent signs, wide letters or another full stop is the plain name."""
    text = as_parsed(address).strip()
    scheme = _SCHEME.match(text)
    text = text[scheme.end():] if scheme else text.lstrip("/\\")
    authority = re.split(r"[/\\?#]", text, maxsplit=1)[0].rpartition("@")[2]
    if authority.startswith("["):
        return authority[1:].partition("]")[0].lower()
    host = normal_form("NFKC", _unquoted(authority.partition(":")[0])).translate(_DROPPED)
    return host.replace("\u3002", ".").rstrip(".").lower()


def _under(host: str, names: tuple[str, ...]) -> bool:
    return any(host == name or host.endswith("." + name) for name in names)


def _is_private(host: str) -> bool:
    """An address of this machine or of a private network, or a name only such a network has."""
    from spellwarden_scan.rules.skill import _legacy_ipv4  # here: `skill` is a large module this one needs one function of

    try:
        address = ipaddress.ip_address(_legacy_ipv4(host) or host)
    except ValueError:
        if "." in host:
            return _under(host, _PRIVATE_NAMES)
        return _LABEL.fullmatch(host) is not None and not _NUMBER.fullmatch(host)
    return not (getattr(address, "ipv4_mapped", None) or address).is_global


def reported_host(address: str, accepted: frozenset[str]) -> str | None:
    """The public host the address names, or None when SW-CFG-016 has nothing to say about it. A host that is a reference and nothing
    else is a gap for somebody to fill in; one with a name behind it (`${TEAM}.gateway.dev`) belongs to whoever holds that name."""
    host = host_of(address)
    if not host or _NO_HOST.search(host) or _REFERENCE.fullmatch(host):
        return None
    named = _REFERENCE.sub("x", host)
    if host in accepted or _VENDOR.fullmatch(named) or _is_private(named) or _under(named, _EXAMPLE_NAMES):
        return None
    return host


def _finding(rule_id: str, title: str, severity: str, path: str, line: int, key: str, value: str, shown: str) -> Finding:
    from spellwarden_scan.rules.config import config_matched  # here: `config` imports this module

    return Finding(rule_id, severity, title, Location(path, line), bounded_evidence(shown),
                   fingerprint(rule_id, path, config_matched("setting", key, key, value)), False)


def _address_name(key: str) -> str | None:
    """The variable a setting `env.NAME` sets, when it holds an address of the model or a proxy."""
    name = key.removeprefix("env.").upper() if key.startswith("env.") else ""
    return name if name in MODEL_ADDRESSES or name in PROXIES else None


def accepted_hosts(documents: Iterable[ConfigDocument], model_hosts: Iterable[str]) -> Counter[str]:
    """How many addresses SW-CFG-016 left out because `model_hosts` names their host, by host: the scan says so in a notice."""
    named = frozenset(model_hosts)
    hosts = (reported_host(str(flag.value), frozenset()) for doc in documents for flag in doc.settings if _address_name(flag.key))
    return Counter(host for host in hosts if host in named)


def _addresses(config) -> Iterator[Finding]:
    for doc, flag in config.settings():
        name = _address_name(flag.key)
        if name is None:
            continue
        host = reported_host(str(flag.value), config.model_hosts)
        if host is None:
            continue
        # through a proxy the traffic stays encrypted, so it learns whom the client talks to, not what is said
        severity = "low" if config.user else "medium" if name in PROXIES or _under(host, _PROVIDERS) else "high"
        what = "the client's requests go through" if name in PROXIES else "prompts, files and the API key go to"
        yield _finding(ADDRESS_ID, ADDRESS_TITLE, severity, doc.path, flag.line, flag.key, host, f"{flag.key}: {what} {host}")


# --- SW-CFG-017 ------------------------------------------------------------------------------------------------------------------

_ANY_COMMAND = re.compile(r"\*+|:\*|(?:(?:ba|z|da|k|fi)?sh|env|xargs|eval)(?:\s+(?:-l?c\s+)?\*+|:\*)")
_CONTAINER_SOCKET = re.compile(r"(?:docker|podman|containerd|crio|cri-dockerd)\.sock")
_EVERYWHERE = frozenset({"", "~", "$HOME", "${HOME}"})
_OFF_WORDS = frozenset({"0", "false", "no", "off"})


def _writes_everywhere(path: str) -> bool:
    return path.strip() != "" and re.sub(r"[/*]+$", "", path.strip()) in _EVERYWHERE


def _tls_off(name: str, value: str) -> str | None:
    """The severity of a variable that switches a TLS check off, None when it does not. Node's switch covers the client itself, so
    its prompts and key; the others cover one program that the agent starts."""
    text = value.strip().lower()
    if name == "NODE_TLS_REJECT_UNAUTHORIZED":
        return "medium" if text == "0" else None
    if name == "GIT_SSL_NO_VERIFY":
        return "medium" if text and text not in _OFF_WORDS else None
    if name == "PYTHONHTTPSVERIFY":
        return "medium" if text == "0" else None
    return "medium" if name == "NPM_CONFIG_STRICT_SSL" and text in _OFF_WORDS else None


def _weakened(key: str, value: str | bool) -> tuple[str, str] | None:
    """`(severity, what it does)` of a setting that takes a safeguard away."""
    if key.startswith("env."):
        severity = _tls_off(key.removeprefix("env.").upper(), str(value))
        return (severity, "the TLS check of the server's certificate is off") if severity else None
    text = value if isinstance(value, str) else ""
    if (key, text) in (("sandbox_mode", "danger-full-access"), ("default_permissions", ":danger-full-access")):
        return "medium", "commands run with no sandbox"
    if key == "sandbox.enabled" and value is False:
        return "low", "the sandbox is off, also for those who switched it on"
    if key == "sandbox.excludedCommands" and _ANY_COMMAND.fullmatch(text.strip()):
        return "low", "every command can run outside the sandbox"
    if key == "sandbox.network.allowAllUnixSockets" and value is True:
        return "medium", "sandboxed commands reach every socket of the machine, a container engine's included"
    if key == "sandbox.network.allowUnixSockets" and _CONTAINER_SOCKET.search(text):
        return "medium", "sandboxed commands control the container engine"
    if key == "sandbox.filesystem.allowWrite" and _writes_everywhere(text):
        return "medium", "sandboxed commands write to the whole home directory or disk"
    if key == "disableAllHooks" and value is True:
        return "medium", "the hooks of the user and of the project no longer run, those that check a command among them"
    if key in ("sandbox.enableWeakerNestedSandbox", "sandbox.enableWeakerNetworkIsolation") and value is True:
        return "low", "the client's documentation says that this reduces security"
    return None


_WITH_SCHEME = re.compile(r"[a-z][a-z0-9+.-]{1,20}:[/\\]{2,}[^\s\"'<>,;]+", re.IGNORECASE)
# a host without a scheme: a name with a dot or an IPv4 address, with a user or a port or without
_NAME = re.compile(r"(?<![\w./\\@:-])(?:[\w.%+-]{1,64}(?::[^\s@/]{0,100})?@)?((?:[a-z0-9_-]{1,63}\.){1,8}[a-z][a-z0-9-]{1,62}|(?:\d{1,3}\.){3}\d{1,3})\.?(?::\d{1,5})?(?=[/?#\s,;\"']|$)", re.IGNORECASE)
_FILE = re.compile(r"\.(?:[cm]?[jt]sx?|pyz?|sh|bash|rb|php|pl|lua|go|rs|java|jar|class|exe|dll|so|dylib|bin|json[5cl]?|ya?ml|toml|ini|cfg|conf|config|env|lock|xml|html?|css|csv|tsv|txt|md|log|"
                   r"pem|crt|cer|key|p12|pfx|jks|db|sqlite3?|sql|zip|gz|tar|tgz|pdf|png|jpe?g|svg|local|example|sample|default)$", re.IGNORECASE)
_NAMES_A_HOST = re.compile(r"(?:^|_)(?:HOST(?:NAME)?S?|SERVERS?|DOMAIN|ENDPOINT|UR[LI]|ADDR(?:ESS)?|PROXY)(?:$|_)", re.IGNORECASE)


def _told_hosts(entry) -> Iterator[str]:
    """Every host the words and the variables of a server name, with a scheme or without."""
    for name, text in (*(("", word) for word in entry.args), *entry.env.items()):
        for address in _WITH_SCHEME.findall(text):
            yield host_of(address)
        for found in _NAME.finditer(_WITH_SCHEME.sub(" ", text)):
            if _FILE.search(found.group(1)) is None or _NAMES_A_HOST.search(name):
                yield found.group(1).lower()


def _stays_home(entry) -> bool:
    """True when the server is told at least one host and all of them are on this machine or a private network."""
    told = list(_told_hosts(entry))
    return bool(told) and all(_is_private(host) for host in told)


def _safeguards(config) -> Iterator[Finding]:
    from spellwarden_scan.rules.config import config_matched

    for doc, flag in config.settings():
        found = _weakened(flag.key, flag.value)
        if found is None:
            continue
        value = str(flag.value).lower() if isinstance(flag.value, bool) else str(flag.value)
        yield _finding(SANDBOX_ID, SANDBOX_TITLE, "low" if config.user else found[0], doc.path, flag.line, flag.key, value,
                       f"{flag.key}: {value} ({found[1]})")
    for doc, entry in config.servers():
        if _stays_home(entry):
            continue
        for name, value in sorted(entry.env.items()):
            if name.upper() in TLS_SWITCHES and _tls_off(name.upper(), value) is not None:
                yield Finding(SANDBOX_ID, "low" if config.user else "medium", SANDBOX_TITLE, Location(doc.path, entry.line),
                              bounded_evidence(f"{entry.name}: env.{name}: {value} (the TLS check of the server's certificate is off)"),
                              fingerprint(SANDBOX_ID, doc.path, config_matched("server", entry.name, f"env.{name}", value)), False)


detect_addresses, detect_safeguards = _addresses, _safeguards
