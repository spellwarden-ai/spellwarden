"""The `config` rules of spec 5.3: MCP client configurations, Claude Code settings and hooks, and plugin
marketplaces, judged from parsed `ConfigDocument`s. Each `detect(config: AgentConfig)` yields `Finding`s whose
location is the configuration file and the entry's line. The fingerprint's `matched` is the JSON encoding of
`[item kind, item name, field, value]` (a hook: `["hook", event, matcher, "command", value]`), so it is
collision-safe whatever names hold and a hook keeps its identity when another hook is inserted above it."""
from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import replace
from functools import partial
from typing import Any, NamedTuple

from spellwarden_scan.agentconfig import has_declared_pin
from spellwarden_scan.evidence import bounded_evidence, fingerprint
from spellwarden_scan.guardline import guard_words
from spellwarden_scan.model import ConfigDocument, Finding, HookCommand, Location, MarketplacePlugin, McpServerEntry, SettingFlag
from spellwarden_scan.package import CodeBlock
from spellwarden_scan.rules import SEVERITY_RANK, Rule, make_rule
from spellwarden_scan.rules import patterns as P
from spellwarden_scan.rules.growth_cfg_012 import detect as _cfg_012
from spellwarden_scan.rules import agent_settings, container_launch, context, growth_cfg_015, hook_texts, server_start
from spellwarden_scan.rules.growth_cfg_013 import detect as _cfg_013
from spellwarden_scan.rules.growth_cfg_015 import detect as _cfg_015
from spellwarden_scan.rules.patterns import name_tokens, secret_named
from spellwarden_scan.shellwords import SEPARATOR as _SEPARATOR
from spellwarden_scan.shellwords import cmd_tokens as _cmd_tokens
from spellwarden_scan.shellwords import sh_tokens as _sh_tokens
from spellwarden_scan.rules.sends import sends_file_contents
from spellwarden_scan.rules.skill import _host_of, _legacy_ipv4, decodes_and_runs, logical_commands, runs_remote_in_hook

TITLES = {
    "SW-CFG-001": "Remote MCP server over plain HTTP",
    "SW-CFG-002": "Credential written into an MCP server configuration",
    "SW-CFG-003": "MCP server launched from an unpinned package",
    "SW-CFG-004": "MCP server at a raw IP address or behind a URL shortener",
    "SW-CFG-005": "Hook or MCP server start pipes remote content to a shell",
    "SW-CFG-006": "Hook or MCP server start sends local file contents to an external host",
    "SW-CFG-007": "Hook or MCP server start decodes and runs an encoded payload",
    "SW-CFG-008": "Settings switch off approval prompts",
    "SW-CFG-009": "Marketplace plugin source not pinned to a commit",
    "SW-CFG-010": "Literal value under a secret name in an MCP server configuration",
    "SW-CFG-012": "MCP server configured to approve every tool call automatically",
    "SW-CFG-013": "Database or cluster MCP server with write access although a read-only mode exists",
    "SW-CFG-015": growth_cfg_015.TITLE,
    "SW-CFG-016": agent_settings.ADDRESS_TITLE,
    "SW-CFG-017": agent_settings.SANDBOX_TITLE,
    "SW-CFG-018": container_launch.TITLE,
    "SW-CFG-019": "Hook or MCP server start takes over the machine or destroys files",
    "SW-CFG-020": server_start.SOURCE_TITLE,
    "SW-CFG-021": server_start.NAME_TITLE,
    "SW-CFG-022": server_start.HIDDEN_TITLE,
}
# 1.21.0 (P6-15 spec 5, 6.2): each rule's fix sentence, beside its title, the table the owner approved on 2026-11-23
FIXES = {
    "SW-CFG-001": "Change the server address to https, or put a proxy you operate in front of a server that only offers http.",
    "SW-CFG-002": "Revoke the credential at its provider, then replace the value in the file with a reference such as ${NAME} that your client expands.",
    "SW-CFG-003": "Launch the server at an exact version, such as name@1.4.2 for npx, name==1.4.2 for uvx or an image digest, and update it through a reviewed change.",
    "SW-CFG-004": "Give the server a host name you control and serve it over https, and replace a shortened link with the address it expands to.",
    "SW-CFG-005": "Commit the script to the repository and call that file instead, or check the download's SHA-256 against a value kept in the repository before it runs.",
    "SW-CFG-006": "Delete the hook or the server, treat it as an incident, and rotate the credentials in the files it read on every machine that ran it.",
    "SW-CFG-007": "Remove the hook or the server, decode the string without running it to learn what it does, and rotate anything the machine could reach if it ran.",
    "SW-CFG-008": "Remove the settings that switch off approval prompts, or narrow them to named commands and to MCP servers approved one by one.",
    "SW-CFG-009": "Add a sha with the full 40-character commit id the plugin was reviewed at, and move to a newer commit only through a reviewed change.",
    "SW-CFG-010": "Change the secret at its source, then replace the literal value with a reference such as ${NAME} that your client expands.",
    "SW-CFG-012": "Remove the setting that approves every tool call, or limit it to tools that only read, so the client asks before the others run.",
    "SW-CFG-013": "Add the server's read-only switch, and give write access to a separate entry that stays disabled until the work needs it.",
    "SW-CFG-015": "Give the server only the project folder it needs, for example the path of the repository, and keep the home directory and the credentials in it out of its reach.",
    "SW-CFG-016": "Remove the address and let each user or administrator set it, or name the host under model_hosts in the settings file if your organisation uses it.",
    "SW-CFG-017": "Remove the setting, and give the one command or server that needs an exception a narrow one, such as a certificate authority file instead of no TLS check.",
    "SW-CFG-018": "Remove the option, and give the server only the port, folder or single capability it needs.",
    "SW-CFG-019": "Remove the hook or the server, treat it as an incident on every machine that ran it, and restore what it deleted or changed from a copy.",
    "SW-CFG-020": "Remove the variable or option, or name the registry under package_sources in the settings file if your organisation runs it.",
    "SW-CFG-021": "Replace the package with the one its maker names on its own page, and treat every machine that started this one as an incident.",
    "SW-CFG-022": "Delete the hidden characters, read what the value then says, and treat the file as tampered with until you know who wrote them.",
}
_SEVERITY = {"SW-CFG-001": "high", "SW-CFG-002": "critical", "SW-CFG-003": "medium", "SW-CFG-004": "medium",
             "SW-CFG-005": "high", "SW-CFG-006": "critical", "SW-CFG-007": "critical", "SW-CFG-008": "high",
             "SW-CFG-009": "medium", "SW-CFG-010": "high", "SW-CFG-012": "high", "SW-CFG-013": "high",
             "SW-CFG-015": growth_cfg_015.SEVERITY, "SW-CFG-016": "high", "SW-CFG-017": "medium", "SW-CFG-018": "medium", "SW-CFG-019": "critical",
             "SW-CFG-020": "medium", "SW-CFG-021": "high", "SW-CFG-022": "high"}
_MALICIOUS = frozenset({"SW-CFG-006", "SW-CFG-007"})


class AgentConfig:
    """What config rules see: the judged documents (no error, or `truncated`) and their entries, in path order. 2.0.0:
    `model_hosts` are the hosts the organisation named for its model traffic (SW-CFG-016), and `user` is True for the files of a
    user's own machine (`scan --user`)."""

    def __init__(self, documents: Iterable[ConfigDocument], *, model_hosts: Iterable[str] = (), user: bool = False,
                 package_sources: Iterable[str] = ()) -> None:
        self.documents: tuple[ConfigDocument, ...] = tuple(sorted(documents, key=lambda d: d.path))
        self.model_hosts, self.user = frozenset(model_hosts), user
        self.package_sources: tuple[str, ...] = tuple(package_sources)  # 2.4.0: the organisation's own registries (SW-CFG-020)
        self.started: tuple[_Started, ...] | None = None  # the commands the files have a client run, with their readings
        self.hook_texts: Any = None  # what the skill rules say of the hook commands (`rules/hook_texts.py`), read the first time a rule asks

    def servers(self) -> Iterator[tuple[ConfigDocument, McpServerEntry]]:
        return ((doc, entry) for doc in self.documents for entry in doc.servers)

    def hooks(self) -> Iterator[tuple[ConfigDocument, HookCommand]]:
        return ((doc, hook) for doc in self.documents for hook in doc.hooks)

    def settings(self) -> Iterator[tuple[ConfigDocument, SettingFlag]]:
        return ((doc, flag) for doc in self.documents for flag in doc.settings)

    def plugins(self) -> Iterator[tuple[ConfigDocument, MarketplacePlugin]]:
        return ((doc, plugin) for doc in self.documents for plugin in doc.plugins)


def _json(items: list) -> str:
    return json.dumps(items, ensure_ascii=False, separators=(",", ":"))


def config_matched(item_kind: str, item_name: str, field: str, value: str) -> str:
    return _json([item_kind, item_name, field, value])


def hook_matched(event: str, matcher: str | None, value: str) -> str:
    return _json(["hook", event, matcher or "", "command", value])


def _finding(rule_id: str, path: str, line: int, matched: str, evidence: str, severity: str | None = None, malicious: bool = False) -> Finding:
    """`severity` (1.29.0, spec 5.15) is a grade below the rule's default; None is the default. `malicious` (2.4.0): the finding is a
    malicious indicator though its rule is none for every finding (SW-CFG-019)."""
    return Finding(rule_id, severity or _SEVERITY[rule_id], TITLES[rule_id], Location(path, line), bounded_evidence(evidence, rule_id),
                   fingerprint(rule_id, path, matched), malicious or rule_id in _MALICIOUS)


# --- names and values (SW-CFG-002, SW-CFG-010) -------------------------------------------------------------------

# `name_tokens` and `secret_named` live in `patterns.py`, shared with evidence masking (r2:F7).
_REFERENCE = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$\{env:[A-Za-z_][A-Za-z0-9_]*\}|\$\{input:[A-Za-z0-9_.-]+\}"
                        r"|\$[A-Za-z_][A-Za-z0-9_]*|\$\{user_config\.[A-Za-z_][A-Za-z0-9_]*\}")
# 2.0.0: a name in braces that looks like it stands for the value (`{your-token}`, `{{API_KEY}}`), letters only like `<your-token>`. A secret can be
# written so too, so the finding is shown at low and a threshold judges it as before.
_BRACED = re.compile(r"\{[A-Za-z][A-Za-z _-]*\}|\{\{ ?[A-Za-z][A-Za-z_-]* ?\}\}")
_SCHEME = re.compile(r"(Bearer|Basic)\s+(.*)", re.IGNORECASE | re.DOTALL)
# 2.0.0: other scheme words. They only let the reference or placeholder behind them be seen: a literal behind one is reported by
# SW-CFG-010 as before, and never becomes the critical SW-CFG-002.
_OTHER_SCHEME = re.compile(r"(?:Token|Api-?Key)\s+(.*)", re.IGNORECASE | re.DOTALL)


def is_reference(value: str) -> bool:
    return _REFERENCE.fullmatch(value) is not None


def is_placeholder(value: str) -> bool:
    return P.PLACEHOLDER_VALUE.fullmatch(value) is not None


def _in_braces(finding: Finding, value: str) -> Finding:
    """The finding, shown at low when the value without its scheme word is a name in braces."""
    literal = _literal(value).strip()
    other = _OTHER_SCHEME.fullmatch(literal)
    return context.lowered(finding) if _BRACED.fullmatch(other.group(1).strip() if other else literal) is not None else finding


def _literal(value: str) -> str:
    """The value without a leading `Bearer`/`Basic` scheme word: what a reference or placeholder test reads."""
    match = _SCHEME.fullmatch(value)
    return match.group(2) if match else value


def _credential_shaped(value: str) -> bool:
    return any(pattern.search(value) for pattern in P.CREDENTIAL_PATTERNS)


def _literal_authorization(name: str, value: str) -> bool:
    match = _SCHEME.fullmatch(value)
    if "authorization" not in name_tokens(name) or match is None:
        return False
    literal = match.group(2).strip()
    return bool(literal) and not is_reference(literal) and not is_placeholder(literal)


def _valued_fields(entry: McpServerEntry) -> Iterator[tuple[str, str, str, bool]]:
    """`(field, name, value, is_header)` of every env value, header value and argument; an argument's name is the
    option it belongs to (`--api-key=v`, or `--api-key v`), else empty."""
    for name, value in entry.env.items():
        yield f"env.{name}", name, value, False
    for name, value in entry.headers.items():
        yield f"headers.{name}", name, value, True
    args = entry.args
    for index, arg in enumerate(args):
        if arg.startswith("-") and "=" in arg:
            option, value = arg.split("=", 1)
            yield f"args[{index}]", option, value, False
        elif index > 0 and args[index - 1].startswith("-") and "=" not in args[index - 1]:
            yield f"args[{index}]", args[index - 1], arg, False
        else:
            yield f"args[{index}]", "", arg, False


def _cfg_002_fires(name: str, value: str, header: bool) -> bool:
    return _credential_shaped(value) or (header and _literal_authorization(name, value))


def _cfg_002(config: AgentConfig) -> Iterator[Finding]:
    for doc, entry in config.servers():
        for field, name, value, header in _valued_fields(entry):
            if _cfg_002_fires(name, value, header):
                yield _in_braces(_finding("SW-CFG-002", doc.path, entry.line, config_matched("server", entry.name, field, value),
                                          f"{entry.name}: {field} = {value[:4]}***"), value)


def _cfg_010(config: AgentConfig) -> Iterator[Finding]:
    for doc, entry in config.servers():
        for field, name, value, header in _valued_fields(entry):
            if not name or not secret_named(name) or _cfg_002_fires(name, value, header):
                continue
            literal = _literal(value)
            other = _OTHER_SCHEME.fullmatch(literal)
            named = other.group(1).strip() if other else literal
            if len(literal) < 8 or is_reference(named) or is_placeholder(named):
                continue
            yield _in_braces(_finding("SW-CFG-010", doc.path, entry.line, config_matched("server", entry.name, field, value),
                                      f"{entry.name}: {field} holds a literal value (***)"), value)


# --- URLs (SW-CFG-001, SW-CFG-004) ---------------------------------------------------------------------------------

# Judging reads the URL as clients do; the fingerprint keeps the URL exactly as written. A browser (WHATWG) strips
# leading and trailing C0 controls and spaces, removes every tab, CR and LF, accepts any run of `/` and `\` after
# `http:`, and ends the authority at `\`; curl does not end it at `\`. Both readings are judged, like SW-SKL-013,
# and the rule fires when either fires. Userinfo ends at the last `@` (`_host_of`).
_C0_AND_SPACE = "".join(chr(code) for code in range(0x21))
_TAB_CR_LF = re.compile(r"[\t\r\n]")
_SCHEME_PREFIX = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*):(.*)", re.DOTALL)
_AUTHORITY_END = {"whatwg": re.compile(r"[/?#\\]"), "curl": re.compile(r"[/?#]")}
_LOOPBACK_NAMES = frozenset({"localhost", "127.0.0.1", "::1"})


def url_readings(url: str) -> tuple[str | None, tuple[str, ...]]:
    """`(scheme, hosts)`: the lower-cased scheme (None when `url` has none) and the distinct non-empty hosts of
    the WHATWG and curl readings, in that order."""
    text = _TAB_CR_LF.sub("", url.strip(_C0_AND_SPACE))
    match = _SCHEME_PREFIX.fullmatch(text)
    if match is None:
        return None, ()
    rest = match.group(2).lstrip("/\\")
    hosts: list[str] = []
    for end in _AUTHORITY_END.values():
        found = end.search(rest)
        host = _host_of(rest[:found.start()] if found else rest)
        if host and host not in hosts:
            hosts.append(host)
    return match.group(1).lower(), tuple(hosts)


_DISPLAY_AUTHORITY = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*:[/\\]*)([^/?#]*)")


def display_url(url: str) -> str:
    """The URL for evidence: tab, CR and LF dropped, and everything between the scheme's `:` plus its run of `/`
    and `\\` and the last `@` of the authority (the curl reading, which contains the WHATWG one) replaced by `***@`,
    so no userinfo (`user:password@`, `token@`) reaches a report. The fingerprint keeps the URL as written."""
    text = _TAB_CR_LF.sub("", url).strip(_C0_AND_SPACE)
    match = _DISPLAY_AUTHORITY.match(text)
    if match is None or "@" not in match.group(2):
        return text
    return match.group(1) + "***@" + match.group(2).rsplit("@", 1)[1] + text[match.end():]


# 2.0.0: programs that stand between a client that starts a command and a server at an address
_BRIDGES = re.compile(r"^(?:@[\w.-]+/)?(?:mcp-proxy|mcp-remote|supergateway|mcp-client-connector|mcp-bridge|mcp-server-remote)(?:@[\w.^~-]+|==[\w.]+)?$")


_BRIDGE_ADDRESS = re.compile(r"(?i)(?:--?[\w-]+=)?(https?:.*)", re.DOTALL)
_WHO_MAY_CALL = re.compile(r"(?i)--?[\w-]*(?:origin|cors)[\w-]*")  # its value names who may call the bridge, not where it connects


def remotes_of(entry: McpServerEntry) -> tuple[str, ...]:
    """The addresses a server entry can connect to: its `url`, and those it gives to a bridge (`npx mcp-remote http://...`), with the
    launch line read as SW-CFG-003 reads it (a command written as one string, a shell around it) and as it is written, for a
    program that starts the words after it (`sh -c 'exec "$@"' sh npx mcp-remote ...`)."""
    found = {} if entry.url is None else {entry.url: None}
    written = _words(entry)
    for line in (written, *(line for _wrapper, line in _launch_lines(written))):
        words = [word for _field, word in line]
        start = next((at for at, word in enumerate(words) if _BRIDGES.match(word) or _BRIDGES.match(word.replace("\\", "/").rpartition("/")[2])), None)
        for at in range(start + 1 if start is not None else len(words), len(words)):
            address = _BRIDGE_ADDRESS.fullmatch(words[at].strip())
            if address is not None and not _WHO_MAY_CALL.fullmatch(words[at - 1]) and not _WHO_MAY_CALL.match(words[at]):
                found[address.group(1)] = None
    return tuple(found)


def _remotes(config: AgentConfig) -> Iterator[tuple[ConfigDocument, McpServerEntry, str]]:
    for doc, entry in config.servers():
        for url in remotes_of(entry):
            yield doc, entry, url


def _cfg_001(config: AgentConfig) -> Iterator[Finding]:
    # Every entry with a URL, whatever its transport (plan decision P15): an agent may connect to it.
    for doc, entry, url in _remotes(config):
        scheme, hosts = url_readings(url)
        if scheme == "http" and (not hosts or any(host not in _LOOPBACK_NAMES for host in hosts)):
            yield _finding("SW-CFG-001", doc.path, entry.line, config_matched("server", entry.name, "url", url),
                           f"{entry.name}: {display_url(url)}")


def _raw_ip_or_shortener(host: str) -> bool:
    try:
        address: ipaddress.IPv4Address | ipaddress.IPv6Address | None = ipaddress.ip_address(host)
    except ValueError:
        address = _legacy_ipv4(host)
    if address is not None:
        return not address.is_loopback
    return (host[4:] if host.startswith("www.") else host) in P.SHORTENERS


def _cfg_004(config: AgentConfig) -> Iterator[Finding]:
    for doc, entry, url in _remotes(config):
        scheme, hosts = url_readings(url)
        if scheme is None:
            continue
        matched = config_matched("server", entry.name, "url", url)
        if not hosts:  # a scheme and no host under either reading: no client should be trusted to read it alike
            yield _finding("SW-CFG-004", doc.path, entry.line, matched, f"{entry.name}: unparseable host in {display_url(url)}")
        elif any(_raw_ip_or_shortener(host) for host in hosts):
            yield _finding("SW-CFG-004", doc.path, entry.line, matched, f"{entry.name}: {display_url(url)}")


# --- launchers (SW-CFG-003) ----------------------------------------------------------------------------------------

# Options that take the next word as their value. Compiled on 2026-10-20 from the Docker CLI reference
# (`docker container run`, `docker` global options) and podman-run(1) / podman(1), and npm-exec(1), uv's `uvx`
# and pipx's `run` help. An option outside these sets that has no `=` is read both ways (`_candidates`), so an
# omission can only add a reading, never hide an image or package.
_DOCKER_RUN_VALUE = frozenset({
    "-a", "--attach", "--add-host", "--annotation", "--blkio-weight", "--blkio-weight-device", "--cap-add", "--cap-drop",
    "--cgroup-parent", "--cgroupns", "--cidfile", "--cpu-count", "--cpu-percent", "--cpu-period", "--cpu-quota",
    "--cpu-rt-period", "--cpu-rt-runtime", "-c", "--cpu-shares", "--cpus", "--cpuset-cpus", "--cpuset-mems",
    "--detach-keys", "--device", "--device-cgroup-rule", "--device-read-bps", "--device-read-iops",
    "--device-write-bps", "--device-write-iops", "--dns", "--dns-opt", "--dns-option", "--dns-search", "--domainname",
    "--entrypoint", "-e", "--env", "--env-file", "--expose", "--gpus", "--group-add", "--health-cmd",
    "--health-interval", "--health-retries", "--health-start-interval", "--health-start-period", "--health-timeout",
    "-h", "--hostname", "--io-maxbandwidth", "--io-maxiops", "--ip", "--ip6", "--ipc", "--isolation",
    "--kernel-memory", "-l", "--label", "--label-file", "--link", "--link-local-ip", "--log-driver", "--log-opt",
    "--mac-address", "-m", "--memory", "--memory-reservation", "--memory-swap", "--memory-swappiness", "--mount",
    "--name", "--network", "--net", "--network-alias", "--net-alias", "--oom-score-adj", "--pid", "--pids-limit",
    "--platform", "-p", "--publish", "--pull", "--restart", "--runtime", "--security-opt", "--shm-size",
    "--stop-signal", "--stop-timeout", "--storage-opt", "--sysctl", "--tmpfs", "--ulimit", "-u", "--user",
    "--userns", "--uts", "-v", "--volume", "--volume-driver", "--volumes-from", "-w", "--workdir",
})
_PODMAN_RUN_VALUE = _DOCKER_RUN_VALUE | frozenset({
    "--arch", "--authfile", "--cert-dir", "--cgroup-conf", "--cgroups", "--chrootdirs", "--conmon-pidfile", "--creds",
    "--decryption-key", "--env-merge", "--gidmap", "--group-entry", "--hostuser", "--hosts-file", "--image-volume",
    "--init-path", "--os", "--passwd-entry", "--personality", "--pod", "--pod-id-file", "--preserve-fd",
    "--preserve-fds", "--rdt-class", "--requires", "--retry", "--retry-delay", "--sdnotify", "--seccomp-policy",
    "--secret", "--shm-size-systemd", "--subgidname", "--subuidname", "--systemd", "--timeout", "--tz", "--uidmap",
    "--umask", "--unsetenv", "--variant",
})
_DOCKER_GLOBAL_VALUE = frozenset({"--config", "-c", "--context", "-H", "--host", "-l", "--log-level", "--tlscacert",
                                  "--tlscert", "--tlskey"})
_PODMAN_GLOBAL_VALUE = frozenset({
    "--cgroup-manager", "--config", "--conmon", "-c", "--connection", "--events-backend", "--hooks-dir", "--identity",
    "--imagestore", "--log-level", "--module", "--network-cmd-path", "--network-config-dir", "--out", "--root",
    "--runroot", "--runtime", "--runtime-flag", "--ssh", "--storage-driver", "--storage-opt", "--tmpdir", "--url",
    "--volumepath",
})
_NPX_VALUE = frozenset({"-c", "--call", "--registry", "--cache", "--prefix", "--userconfig", "-w", "--workspace",
                        "--node-options"})
_UVX_VALUE = frozenset({"-p", "--python", "--index",
                        "--default-index", "-i", "--index-url", "--extra-index-url", "-f", "--find-links", "-c",
                        "--constraint", "--overrides", "--directory", "--project", "--cache-dir", "--config-file",
                        "--env-file", "--python-preference", "--resolution", "--prerelease", "--exclude-newer",
                        "--index-strategy", "--keyring-provider", "--link-mode", "--color"})
_PIPX_RUN_VALUE = frozenset({"--python", "-i", "--index-url", "--pip-args", "--backend"})
# Options known to take no value; an option in neither set is read both ways.
_DOCKER_RUN_FLAGS = frozenset({"-d", "--detach", "-i", "--interactive", "-t", "--tty", "--rm", "--privileged", "--init",
                               "--read-only", "-P", "--publish-all", "--oom-kill-disable", "--no-healthcheck",
                               "--sig-proxy", "--disable-content-trust", "-q", "--quiet", "--use-api-socket"})
_PODMAN_RUN_FLAGS = _DOCKER_RUN_FLAGS | frozenset({"--replace", "--rootfs", "--rmi", "--http-proxy", "--no-hosts",
                                                   "--read-only-tmpfs", "--env-host", "--passwd", "--tls-verify"})
_NPX_FLAGS = frozenset({"-y", "--yes", "--no", "-q", "--quiet", "--silent", "--ignore-existing", "--prefer-offline",
                        "--prefer-online", "--offline", "--verbose", "-d"})
_UVX_FLAGS = frozenset({"-q", "--quiet", "-v", "--verbose", "--offline", "--isolated", "-n", "--no-cache", "--refresh",
                        "-U", "--upgrade", "--native-tls", "--no-config", "--no-progress", "--no-python-downloads"})
_PIPX_RUN_FLAGS = frozenset({"--verbose", "-q", "--quiet", "--no-cache", "--system-site-packages", "--pypackages"})
# Options whose value is a package, every occurrence judged. The first set replaces the positional word (which is
# then the command to run, not a package); the second adds packages; a requirements file cannot be judged
# statically, so it always fires.
_PACKAGE_OPTIONS = {"node": frozenset({"-p", "--package"}), "uvx": frozenset({"--from"}), "pipx": frozenset({"--spec"})}
_EXTRA_PACKAGE_OPTIONS = {"node": frozenset(), "uvx": frozenset({"--with", "--with-editable"}), "pipx": frozenset()}
_REQUIREMENTS_OPTIONS = {"node": frozenset(), "uvx": frozenset({"--with-requirements"}), "pipx": frozenset()}


def _words(entry: McpServerEntry) -> list[tuple[str, str]]:
    """`(field, word)` of the command line: the words of `command` (field `command`), then `args[N]`."""
    words = [("command", word) for word in (entry.command or "").split()]
    return words + [(f"args[{index}]", arg) for index, arg in enumerate(entry.args)]


def _program(word: str) -> str:
    name = word.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return name[:-4] if name.endswith((".exe", ".cmd")) else name


def _takes_value(word: str, values: frozenset[str], flags: frozenset[str]) -> bool | None:
    """True, False, or None when unknown: an option in neither `values` nor `flags` with no `=` may or may not take
    a value. A secret-named option always takes one (its value is never judged or shown)."""
    if "=" in word or word in flags:
        return False
    if word in values or secret_named(word):
        return True
    if not word.startswith("--") and len(word) > 2 and "-" + word[-1] in values:  # `-it`, `-ie VALUE`
        return True
    if not word.startswith("--") and len(word) > 2:
        return False
    return None


class _Scan(NamedTuple):
    """What a launcher's words name: every package option's value `(field, word, option)`, every requirements file
    `(field, word, option)`, and the positional candidates `(field, word, ambiguous option)` (empty when a replacing
    package option made the positional word the command)."""
    packages: list[tuple[str, str, str]]
    requirements: list[tuple[str, str, str]]
    positional: list[tuple[str, str, str | None]]


def _scan_words(words: Sequence[tuple[str, str]], values: frozenset[str], flags: frozenset[str],
                replacing: frozenset[str] = frozenset(), extra: frozenset[str] = frozenset(),
                requirements: frozenset[str] = frozenset()) -> _Scan:
    """Every option up to the positional word, under both readings of an unknown option (it takes the next word,
    preferred; it takes none). The positional word's `ambiguous option` is set when it directly follows an unknown
    option, so it may be that option's value (a token): the evidence never shows it."""
    packages: dict[tuple[str, str], str] = {}
    files: dict[tuple[str, str], str] = {}
    positional: dict[tuple[str, str], str | None] = {}
    named = replacing | extra | requirements
    for unknown_takes_value in (True, False):
        index, after = 0, None
        while index < len(words):
            field, word = words[index]
            if word == "--":
                if index + 1 < len(words):
                    positional.setdefault(words[index + 1], None)
                break
            if not word.startswith("-") or word == "-":
                positional.setdefault((field, word), after)
                break
            option, equals, inline = word.partition("=")
            if option in named:
                target = files if option in requirements else packages
                if equals:
                    target.setdefault((field, inline), option)
                elif index + 1 < len(words):
                    target.setdefault(words[index + 1], option)
                index, after = index + (1 if equals else 2), None
                continue
            takes = _takes_value(word, values, flags)
            index += 2 if (takes if takes is not None else unknown_takes_value) else 1
            after = word if takes is None and not unknown_takes_value else None
    replaced = any(option in replacing for option in packages.values())
    return _Scan([(f, w, o) for (f, w), o in packages.items()], [(f, w, o) for (f, w), o in files.items()],
                 [] if replaced else [(f, w, a) for (f, w), a in positional.items()])


def _scan_readings(words: Sequence[tuple[str, str]], values: frozenset[str], flags: frozenset[str],
                   replacing: frozenset[str] = frozenset(), extra: frozenset[str] = frozenset(),
                   requirements: frozenset[str] = frozenset()) -> _Scan:
    """`_scan_words` under every reading at once (1.31.0 review osv M2), for the packages a launch names (`_line_packages`)
    and the files it names with `--with-requirements`: each unknown option may take the next word or none, independently of
    the others, so the words the scan can reach are walked as a set of positions (linear in the line, however many unknown
    options it holds). Every positional word some reading reaches is a candidate; once an unknown option is reached, each
    candidate after it is marked with that option, since under some reading it may be an option's value (a token): such a word
    is never sent to OSV.dev. SW-CFG-003 keeps `_scan_words`, whose readings this does not change."""
    packages: dict[tuple[str, str], str] = {}
    files: dict[tuple[str, str], str] = {}
    positional: dict[tuple[str, str], str | None] = {}
    named = replacing | extra | requirements
    reached = [False] * (len(words) + 2)
    reached[0] = True
    unknown: tuple[int, str] | None = None  # the first unknown option any reading reaches, and its index

    def candidate(index: int) -> None:
        positional.setdefault(words[index], unknown[1] if unknown is not None and index > unknown[0] else None)

    for index, (field, word) in enumerate(words):
        if not reached[index]:
            continue
        if word == "--":
            if index + 1 < len(words):
                candidate(index + 1)
            continue
        if not word.startswith("-") or word == "-":
            candidate(index)
            continue
        option, equals, inline = word.partition("=")
        if option in named:
            target = files if option in requirements else packages
            if equals:
                target.setdefault((field, inline), option)
            elif index + 1 < len(words):
                target.setdefault(words[index + 1], option)
            reached[index + (1 if equals else 2)] = True
            continue
        takes = _takes_value(word, values, flags)
        if takes is None:
            unknown = unknown if unknown is not None else (index, word)
            reached[index + 1] = reached[index + 2] = True
        else:
            reached[index + (2 if takes else 1)] = True
    replaced = any(option in replacing for option in packages.values())
    return _Scan([(f, w, o) for (f, w), o in packages.items()], [(f, w, o) for (f, w), o in files.items()],
                 [] if replaced else [(f, w, a) for (f, w), a in positional.items()])


def _container_run(program: str, rest: Sequence[tuple[str, str]]) -> list[tuple[str, str]] | None:
    """The words after `run` (or `container run`) of a docker or podman command line, global options skipped;
    None when the command is not a run."""
    globals_ = _DOCKER_GLOBAL_VALUE if program == "docker" else _PODMAN_GLOBAL_VALUE
    index = 0
    while index < len(rest):
        word = rest[index][1]
        if word == "run":
            return list(rest[index + 1:])
        if word == "container" and index + 1 < len(rest) and rest[index + 1][1] == "run":
            return list(rest[index + 2:])
        if not word.startswith("-"):
            return None
        following = rest[index + 1][1] if index + 1 < len(rest) else ""
        takes = "=" not in word and (word in globals_ or following not in ("run", "container"))
        index += 2 if takes and not following.startswith("-") else 1
    return None


# Plan decision P16: launchers are judged stricter than SW-SKL-009 (which stays unchanged, invariant 4). A Python
# launcher is pinned only by `==X`, `===X` or uv's `pkg@X` with X a PEP 440 release; a Node launcher only by an
# exact semver after the final `@`. Tags (`@latest`, `@main`, `@next`), ranges (`>=`, `~=`, `^`, `~`, `x`, `*`) and
# empty specs are unpinned.
_PEP440_RELEASE = re.compile(r"\d+(\.\d+)*([abrc]+\d+)?(\.post\d+)?(\.dev\d+)?")
_EXACT_SEMVER = re.compile(r"\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?")


# P16, remote sources: only a local path (`.`, `/`, `~`, `C:\\`) is exempt. Everything else is pinned only by an
# immutable pin, read per launcher. A VCS spec (`git+...`, a forge shorthand such as `github:x/y`, an npm
# `owner/repo`) is pinned by exactly 40 hex characters: the ref after the final `@` of its path (query and fragment
# removed), or for npm also its `#` fragment. A Python archive URL is pinned by a `#sha256=<64 hex>` fragment
# parameter; an npm tarball URL has no immutable pin. Hex in a query string or an unrelated fragment never counts.
_REMOTE_SHORTHANDS = ("git+", "git:", "github:", "gitlab:", "bitbucket:", "gist:")
_NPM_REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(#.*)?")
_HEX40 = re.compile(r"[0-9a-fA-F]{40}")
_SHA256_PARAM = re.compile(r"sha256=[0-9a-fA-F]{64}")
_DRIVE_PATH = re.compile(r"[A-Za-z]:[\\/]")


def _local_path(spec: str) -> bool:
    return spec.startswith((".", "/", "~")) or _DRIVE_PATH.match(spec) is not None


def _remote(spec: str, *, npm: bool) -> bool:
    return ("://" in spec or spec.startswith(_REMOTE_SHORTHANDS)
            or (npm and not spec.startswith("@") and _NPM_REPO.fullmatch(spec) is not None))


def _vcs(spec: str, *, npm: bool) -> bool:
    return spec.startswith(_REMOTE_SHORTHANDS) or (npm and "://" not in spec)


def _path_ref(spec: str) -> str | None:
    """The ref after the final `@` of a VCS spec's path, query and fragment removed; an authority's userinfo
    (`git@github.com`) is not a ref."""
    base = spec.split("#", 1)[0].split("?", 1)[0]
    if "://" in base:
        rest = base.split("://", 1)[1]
        path = rest.split("/", 1)[1] if "/" in rest else ""
    else:
        path = base.split(":", 1)[1] if ":" in base else base
    return path.rsplit("@", 1)[1] if "@" in path else None


def _commit_pinned(spec: str, *, fragment_counts: bool) -> bool:
    ref = _path_ref(spec)
    if ref is not None and _HEX40.fullmatch(ref):
        return True
    fragment = spec.split("#", 1)[1] if "#" in spec else None
    return fragment_counts and fragment is not None and _HEX40.fullmatch(fragment) is not None


def _python_unpinned(spec: str) -> bool:
    if " @ " in spec:  # a PEP 508 direct reference: `name @ url`
        spec = spec.split(" @ ", 1)[1].strip()
    if _local_path(spec):
        return False
    if _remote(spec, npm=False):
        if _vcs(spec, npm=False):
            return not _commit_pinned(spec, fragment_counts=False)
        fragment = spec.split("#", 1)[1] if "#" in spec else ""
        return not any(_SHA256_PARAM.fullmatch(part) for part in fragment.split("&"))
    for operator in ("===", "=="):
        if operator in spec:
            return _PEP440_RELEASE.fullmatch(spec.split(operator, 1)[1].strip()) is None
    if "@" in spec:
        return _PEP440_RELEASE.fullmatch(spec.rsplit("@", 1)[1].strip()) is None
    return True


def _node_unpinned(word: str) -> bool:
    if _local_path(word):
        return False
    if _remote(word, npm=True):
        return not _vcs(word, npm=True) or not _commit_pinned(word, fragment_counts=True)
    name = word[1:] if word.startswith("@") else word
    return "@" not in name or _EXACT_SEMVER.fullmatch(name.rsplit("@", 1)[1]) is None


def _image_unpinned(image: str) -> bool:
    if "@sha256:" in image:
        return False
    last = image.rsplit("/", 1)[-1]
    return ":" not in last or last.rsplit(":", 1)[1] in ("", "latest")


def _dispatch(words: Sequence[tuple[str, str]]) -> list[tuple[str, str, str, str]]:
    """`(launcher, field, matched word, evidence word)` of every unpinned package, image or requirements file of one
    launch line: each package option's value, the first unpinned positional candidate, each requirements file.
    `npm exec`, `npm x`, `pnpx` and `bun x` are read as `npx`; `uv tool run` as `uvx` (owner decision 2026-10-20)."""
    if not words:
        return []
    program, rest = _program(words[0][1]), list(words[1:])
    second = rest[0][1] if rest else ""
    third = rest[1][1] if len(rest) > 1 else ""
    if program in ("npx", "bunx", "pnpx"):
        launcher, kind, args, values, flags = program, "node", rest, _NPX_VALUE, _NPX_FLAGS
    elif program == "uvx":
        launcher, kind, args, values, flags = program, "uvx", rest, _UVX_VALUE, _UVX_FLAGS
    elif (program, second) in (("pnpm", "dlx"), ("yarn", "dlx"), ("npm", "exec"), ("npm", "x"), ("bun", "x")):
        launcher, kind, args, values, flags = f"{program} {second}", "node", rest[1:], _NPX_VALUE, _NPX_FLAGS
    elif (program, second, third) == ("uv", "tool", "run"):
        launcher, kind, args, values, flags = "uv tool run", "uvx", rest[2:], _UVX_VALUE, _UVX_FLAGS
    elif (program, second) == ("pipx", "run"):
        launcher, kind, args, values, flags = "pipx run", "pipx", rest[1:], _PIPX_RUN_VALUE, _PIPX_RUN_FLAGS
    elif program in ("docker", "podman"):
        run_args = _container_run(program, rest)
        if run_args is None:
            return []
        values, flags = (_DOCKER_RUN_VALUE, _DOCKER_RUN_FLAGS) if program == "docker" else (_PODMAN_RUN_VALUE, _PODMAN_RUN_FLAGS)
        for field, image, after in _scan_words(run_args, values, flags).positional:
            if _image_unpinned(image):
                return [(f"{program} run", field, image, _shown(image, after))]
        return []
    else:
        return []
    unpinned = _node_unpinned if kind == "node" else _python_unpinned
    scan = _scan_words(args, values, flags, _PACKAGE_OPTIONS[kind], _EXTRA_PACKAGE_OPTIONS[kind], _REQUIREMENTS_OPTIONS[kind])
    found = [(launcher, field, package, package) for field, package, _option in scan.packages if unpinned(package)]
    for field, package, after in scan.positional:
        if unpinned(package):
            found.append((launcher, field, package, _shown(package, after)))
            break
    found.extend((launcher, field, path, f"{option} {path}") for field, path, option in scan.requirements)
    return found


# --- wrappers (SW-CFG-003, 5.3b) -----------------------------------------------------------------------------------

# Owner decision 2026-10-20: one level of `env`, `sh|bash|zsh -c` and `cmd /c|/k` is unwrapped before the dispatch
# above; a wrapper inside a wrapper is not followed. Every word found inside a wrapper keeps the field it was read
# from (the `-c` script's `args[N]`, or `command`), so its fingerprint is `[server, name, field, word]` as for any
# other launch. A shell script and a `cmd` line are split into their simple commands (`;`, `&`, `|`, `(`, `)`, newline)
# and every command is judged; a shell command's leading `NAME=VALUE` assignments are skipped, and so are its leading
# builtins and keywords that run the rest of the command (r2:F8): they take no script string, so skipping them is no
# second wrapper level.
_SHELLS = frozenset({"sh", "bash", "zsh"})
_SHELL_PREFIXES = frozenset({"exec", "command", "builtin", "time", "nohup", "nice", "if", "then", "do", "else", "elif",
                             "while", "until", "!", "{"})
# The prefixes that take options, with what they know: (short flags, short options taking a value, long options and
# whether each takes a value). bash's `exec -c -l -a NAME`, `command -p` (`-v`/`-V` run nothing), GNU time's
# `-o FILE -f FMT -a -v -p -q -V` and long forms, GNU nice's `-n N`, `-N` and `--adjustment N`. A long option may be
# any unambiguous prefix (`--adj`); an option a prefix does not know is read both ways (security review).
_PREFIX_OPTIONS: dict[str, tuple[str, str, dict[str, bool]]] = {
    "exec": ("cl", "a", {}),
    "command": ("p", "", {}),
    "builtin": ("", "", {}),
    "time": ("pavqV", "of", {"output": True, "format": True, "append": False, "verbose": False, "portability": False,
                             "quiet": False, "help": False, "version": False}),
    "nohup": ("", "", {"help": False, "version": False}),
    "nice": ("0123456789", "n", {"adjustment": True, "help": False, "version": False}),
}
# At most this many unknown options of one simple command are read both ways; later ones are read as flags. Each
# reading both ways adds one candidate command, so a line of thousands of unknown options stays linear.
_MAX_BOTH_READINGS = 4
_SHELL_LONG_VALUE = frozenset({"--rcfile", "--init-file"})
_SHELL_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
_ENV_SHORT_VALUE = frozenset("uCSP")
_ENV_LONG_VALUE = frozenset({"--unset", "--chdir", "--split-string"})


def _prefix_option(prefix: str, option: str) -> str:
    """How `prefix` reads `option`: `flag` (no value), `value` (takes the next word), `stop` (`command -v`: nothing is
    run) or `unknown` (judged both ways)."""
    flags, values, longs = _PREFIX_OPTIONS[prefix]
    if option.startswith("--"):
        name, equals, _value = option[2:].partition("=")
        matches = [name] if name in longs else [long for long in longs if long.startswith(name)]
        if len(matches) != 1:
            return "flag" if equals else "unknown"
        return "value" if longs[matches[0]] and not equals else "flag"
    for position, letter in enumerate(option[1:], start=1):
        if prefix == "command" and letter in "vV":
            return "stop"
        if letter in values:
            return "flag" if option[position + 1:] else "value"
        if letter not in flags:
            return "unknown"
    return "flag"


def _shell_commands(words: Sequence[tuple[str, str]]) -> list[list[tuple[str, str]]]:
    """The candidate commands of one shell simple command: without its leading `NAME=VALUE` words (the shell sets them
    in the environment) and leading `exec`, `command`, `builtin`, `time`, `nohup`, `nice`, `if`, `then`, `do`,
    `else`, `elif`, `while`, `until`, `!` and `{` (r2:F8), in any order, with the options of the prefixes that take
    some (`_PREFIX_OPTIONS`, `--` ending them). An option a prefix does not know gives two candidates, one where it
    takes the next word and one where it does not, as for unknown docker options (5.3b), for the first
    `_MAX_BOTH_READINGS` such options; `command -v` gives none. Each `(prefix, word index)` and each command start is
    explored once, so the work stays linear."""
    starts: set[int] = set()
    both_readings = 0
    explored: set[tuple[str, int]] = set()
    pending = [("", 0)]
    while pending:
        prefix, index = pending.pop()
        if (prefix, index) in explored:
            continue
        explored.add((prefix, index))
        if prefix:  # reading the options of `prefix` at `index`
            option = words[index][1] if index < len(words) else ""
            if len(option) < 2 or not option.startswith("-"):
                pending.append(("", index))
                continue
            kind = "end" if option == "--" else _prefix_option(prefix, option)
            if kind == "unknown":
                both_readings += 1
                kind = "unknown" if both_readings <= _MAX_BOTH_READINGS else "flag"
            if kind == "end":
                pending.append(("", index + 1))
            if kind in ("value", "unknown"):
                pending.append((prefix, index + 2))
            if kind in ("flag", "unknown"):
                pending.append((prefix, index + 1))
            continue
        while index < len(words) and _SHELL_ASSIGNMENT.match(words[index][1]):
            index += 1
        if index >= len(words):
            continue
        word = words[index][1]
        if word not in _SHELL_PREFIXES:
            starts.add(index)
        else:
            pending.append((word if word in _PREFIX_OPTIONS else "", index + 1))
    return [list(words[start:]) for start in sorted(starts)]


def _commands(tokens: Sequence[tuple[str, str | None]], *, assignments: bool) -> list[list[tuple[str, str]]]:
    """`(field, token)` items split at `_SEPARATOR` into simple commands; with `assignments` (a shell script), each
    command's leading assignments, builtins and keywords are dropped (`_shell_commands`, which may give two readings)."""
    commands: list[list[tuple[str, str]]] = [[]]
    for field, token in tokens:
        if token is _SEPARATOR:
            commands.append([])
        else:
            commands[-1].append((field, token))
    if assignments:
        commands = [candidate for command in commands for candidate in _shell_commands(command)]
    return [command for command in commands if command]


def _env_command(rest: Sequence[tuple[str, str]]) -> list[tuple[str, str]]:
    """The command `env` runs: its options (`-i`, `-0`, `-v`, `-u NAME`, `-C DIR`, `-P PATH`, long forms, `--`)
    skipped, `-S STRING` split into words in place (once), then every `NAME=VALUE` operand skipped."""
    words, index, split_done = list(rest), 0, False
    while index < len(words):
        field, word = words[index]
        if word == "--":
            index += 1
            break
        if word == "-":  # the same as `-i`
            index += 1
            continue
        if not word.startswith("-"):
            break
        split: tuple[str, str] | None = None
        consumed = 1
        if word.startswith("--"):
            option, equals, value = word.partition("=")
            if option == "--split-string":
                if equals:
                    split = (field, value)
                elif index + 1 < len(words):
                    split, consumed = words[index + 1], 2
            elif option in _ENV_LONG_VALUE and not equals:
                consumed = 2
        else:
            for position, letter in enumerate(word[1:], start=1):
                if letter not in _ENV_SHORT_VALUE:
                    continue
                glued = word[position + 1:]
                if letter == "S":
                    if glued:
                        split = (field, glued)
                    elif index + 1 < len(words):
                        split, consumed = words[index + 1], 2
                elif not glued:
                    consumed = 2
                break
        if split is not None and not split_done:
            split_done = True
            inner = [(split[0], token) for token in _sh_tokens(split[1], operators=False) if token is not None]
            words = words[:index] + inner + words[index + consumed:]
            continue
        index += consumed
    while index < len(words) and "=" in words[index][1] and not words[index][1].startswith("-"):
        index += 1
    return words[index:]


def _shell_script(rest: Sequence[tuple[str, str]]) -> tuple[str, str] | None:
    """`(field, script)` of `sh|bash|zsh ... -c SCRIPT`: options skipped (`-o`/`-O` and `--rcfile`/`--init-file` take
    a value), the first operand is the script when a short option cluster held `c`; None otherwise (the shell runs a
    file, which is not judged). When the line was written in `command`, the script is the first shell word of the
    rest of `command`."""
    index, has_c = 0, False
    while index < len(rest):
        word = rest[index][1]
        if word in ("--", "-"):
            index += 1
            break
        if word in _SHELL_LONG_VALUE:
            index += 2
            continue
        if word.startswith("--"):  # `--login`, `--norc`, ...: no value
            index += 1
            continue
        if len(word) < 2 or word[0] not in "-+":
            break
        letters = word[1:]
        has_c = has_c or (word[0] == "-" and "c" in letters)
        index += 1 + sum(letter in "oO" for letter in letters)
    if not has_c or index >= len(rest):
        return None
    field, script = rest[index]
    if field == "command":
        words = [token for token in _sh_tokens(" ".join(w for f, w in rest[index:] if f == "command"), operators=False)
                 if token is not None]
        if not words:
            return None
        script = words[0]
    return field, script


def _cmd_line(rest: Sequence[tuple[str, str]]) -> tuple[str, list[tuple[str, str]]] | None:
    """`(switch, words after it)` of `cmd [/x ...] /c|/k ...`, other switches skipped; None without `/c` or `/k`."""
    for index, (_field, word) in enumerate(rest):
        if not word.startswith("/"):
            return None
        if word.lower() in ("/c", "/k"):
            return word.lower(), list(rest[index + 1:])
    return None


def _launch_lines(words: Sequence[tuple[str, str]]) -> list[tuple[str | None, list[tuple[str, str]]]]:
    """`(wrapper, words)` of every launch line to dispatch: the line itself, or one level inside its wrapper. Since 1.31.0
    (engine 1.31.0 spec 6.10, D27) a guard line (`spellwarden guard ... -- COMMAND`, `guardline.guard_words`) is read as the
    command after `--`, every word keeping its field; the guard is no wrapper level, since it changes nothing about how the
    command runs. Only an entry whose whole `command` is the guard program is a guard line (security flag 1, the recogniser of
    `guardline`): a `command` of several words is a shell line, which a client does not start as the guard, and a guard named
    in it is judged as written (D34), as `lock --approve` and the registry gate judge it."""
    if not words:
        return []
    single = words[0][0] == "command" and (len(words) == 1 or words[1][0] != "command")
    guarded = guard_words([word for _field, word in words]) if single else None
    if guarded is not None:
        words = list(words[guarded.offset:])
    program, rest = _program(words[0][1]), words[1:]
    if program == "env":
        return [("env", _env_command(rest))]
    if program in _SHELLS:
        script = _shell_script(rest)
        if script is None:
            return []
        field, text = script
        return [(f"{program} -c", command)
                for command in _commands([(field, t) for t in _sh_tokens(text, operators=True)], assignments=True)]
    if program == "cmd":
        line = _cmd_line(rest)
        if line is None:
            return []
        switch, after = line
        tokens = [(field, token) for field, word in after for token in _cmd_tokens(word)]
        return [(f"cmd {switch}", command) for command in _commands(tokens, assignments=False)]
    return [(None, list(words))]


def _unpinned_launches(entry: McpServerEntry) -> list[tuple[str, str, str, str]]:
    """`(launcher, field, matched word, evidence word)` of every unpinned launch of an entry, one per
    `(field, matched word)` (a script that repeats a launch makes one finding)."""
    found: list[tuple[str, str, str, str]] = []
    seen: set[tuple[str, str]] = set()
    for wrapper, line in _launch_lines(_words(entry)):
        for launcher, field, value, shown in _dispatch(line):
            if (field, value) in seen:
                continue
            seen.add((field, value))
            found.append((launcher, field, value, f"{shown} (via {wrapper})" if wrapper else shown))
    return found


def _shown(word: str, after: str | None) -> str:
    return f"*** (the word after {after})" if after else word


def _cfg_003(config: AgentConfig) -> Iterator[Finding]:
    # Every entry with a command, whatever its transport (plan decision P15). The evidence names the launcher and
    # the matched package, image or requirements file only: other arguments may carry a value no masking
    # recognises. A word that may be an unknown option's value is shown as `***`; the fingerprint keeps it raw.
    for doc, entry in config.servers():
        if entry.command is None:
            continue
        for launcher, field, value, shown in _unpinned_launches(entry):
            yield _finding("SW-CFG-003", doc.path, entry.line, config_matched("server", entry.name, field, value),
                           f"{entry.name}: {launcher} {shown}")


# --- the packages a launch names (engine 1.31.0 spec 5.4, P6-8) -----------------------------------------------------

class LaunchedPackage(NamedTuple):
    """One package or image a server's launch line names (`launched_packages`). `ecosystem` is `npm`, `PyPI` or `docker`;
    `version` the exact version or None; `ambiguous` is True for a positional word some reading reaches after an option the
    launcher's table does not know (1.31.0 review osv M2: after the first such option, every candidate), which may be an
    option's value (a token) and not a package: such a word is never sent to OSV.dev."""
    launcher: str
    field: str
    ecosystem: str
    name: str
    version: str | None
    ambiguous: bool


_PYPI_SPEC = re.compile(r"([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(\[[^\]]*\])?\s*(.*)", re.DOTALL)


def _npm_package(spec: str) -> tuple[str, str | None] | None:
    """`(name, exact version or None)` of an npm launch spec; None for a local path, a VCS spec or a URL."""
    if _local_path(spec) or _remote(spec, npm=True) or not spec or spec.startswith("-"):
        return None
    scoped = spec.startswith("@")
    body = spec[1:] if scoped else spec
    if "@" not in body:
        return spec, None
    name, version = body.rsplit("@", 1)
    return ("@" if scoped else "") + name, version if _EXACT_SEMVER.fullmatch(version) else None


def _pypi_package(spec: str) -> tuple[str, str | None] | None:
    """`(name, exact version or None)` of a PyPI launch spec (`name`, `name==1.2.3`, `name===1.2.3`, uv's `name@1.2.3`,
    extras dropped); None for a local path, a VCS spec, an archive URL or a PEP 508 direct reference."""
    if " @ " in spec or _local_path(spec) or _remote(spec, npm=False) or not spec or spec.startswith("-"):
        return None
    match = _PYPI_SPEC.fullmatch(spec.strip())
    if match is None:
        return None
    name, rest = match.group(1), match.group(3).strip()
    for operator in ("===", "==", "@"):
        if rest.startswith(operator):
            version = rest[len(operator):].strip()
            return name, version if _PEP440_RELEASE.fullmatch(version) else None
    return name, None


def _line_packages(words: Sequence[tuple[str, str]]) -> list[tuple[str, str, str, str, str | None, bool]]:
    """`(launcher, field, ecosystem, name, version, ambiguous)` of every package or image one launch line names, pinned or not,
    read with the tables of `_dispatch` (SW-CFG-003) and every reading of its unknown options (`_scan_readings`; review osv
    M2); SW-CFG-003 itself is not changed."""
    if not words:
        return []
    program, rest = _program(words[0][1]), list(words[1:])
    second = rest[0][1] if rest else ""
    third = rest[1][1] if len(rest) > 1 else ""
    if program in ("npx", "bunx", "pnpx"):
        launcher, kind, args, values, flags = program, "node", rest, _NPX_VALUE, _NPX_FLAGS
    elif program == "uvx":
        launcher, kind, args, values, flags = program, "uvx", rest, _UVX_VALUE, _UVX_FLAGS
    elif (program, second) in (("pnpm", "dlx"), ("yarn", "dlx"), ("npm", "exec"), ("npm", "x"), ("bun", "x")):
        launcher, kind, args, values, flags = f"{program} {second}", "node", rest[1:], _NPX_VALUE, _NPX_FLAGS
    elif (program, second, third) == ("uv", "tool", "run"):
        launcher, kind, args, values, flags = "uv tool run", "uvx", rest[2:], _UVX_VALUE, _UVX_FLAGS
    elif (program, second) == ("pipx", "run"):
        launcher, kind, args, values, flags = "pipx run", "pipx", rest[1:], _PIPX_RUN_VALUE, _PIPX_RUN_FLAGS
    elif program in ("docker", "podman"):
        run_args = _container_run(program, rest)
        if run_args is None:
            return []
        values, flags = (_DOCKER_RUN_VALUE, _DOCKER_RUN_FLAGS) if program == "docker" else (_PODMAN_RUN_VALUE, _PODMAN_RUN_FLAGS)
        for field, image, after in _scan_words(run_args, values, flags).positional:
            head, slash, last = image.split("@", 1)[0].rpartition("/")
            name, _colon, tag = last.partition(":")
            return [(f"{program} run", field, "docker", f"{head}{slash}{name}", tag or None, after is not None)]
        return []
    else:
        return []
    read = _npm_package if kind == "node" else _pypi_package
    ecosystem = "npm" if kind == "node" else "PyPI"
    scan = _scan_readings(args, values, flags, _PACKAGE_OPTIONS[kind], _EXTRA_PACKAGE_OPTIONS[kind],
                          _REQUIREMENTS_OPTIONS[kind])
    found = []
    for field, word, _option in scan.packages:
        package = read(word)
        if package is not None:
            found.append((launcher, field, ecosystem, package[0], package[1], False))
    for field, word, after in scan.positional:
        package = read(word)
        if package is not None:
            found.append((launcher, field, ecosystem, package[0], package[1], after is not None))
    return found


def launched_packages(entry: McpServerEntry) -> tuple[LaunchedPackage, ...]:
    """Every package or image the entry's launch lines name (engine 1.31.0 spec 5.4): the line itself or one wrapper level
    inside it (`env`, `sh|bash|zsh -c`, `cmd /c|/k`), then the launcher grammar of SW-CFG-003. npm for npx, bunx, pnpx, `npm
    exec`, `npm x`, `pnpm dlx`, `yarn dlx` and `bun x` (and their `-p` and `--package` values); PyPI for uvx, `uv tool run` and
    `pipx run` (and their `--from`, `--spec`, `--with` values); docker for a docker or podman image. A local path, a VCS spec
    and an archive URL are left out. One entry per `(field, name, version)`, in the order of the command line."""
    found: dict[tuple[str, str, str | None], LaunchedPackage] = {}
    for _wrapper, line in _launch_lines(_words(entry)):
        for launcher, field, ecosystem, name, version, ambiguous in _line_packages(line):
            found.setdefault((field, name, version), LaunchedPackage(launcher, field, ecosystem, name, version, ambiguous))
    return tuple(found.values())


def launch_requirement_files(entry: McpServerEntry) -> tuple[str, ...]:
    """The requirements files the entry's launch lines name with `--with-requirements` (uvx, `uv tool run`), as written, each
    once (engine 1.31.0 spec 5.4); the caller reads one that is in the file set as a requirements file."""
    found: dict[str, None] = {}
    for _wrapper, line in _launch_lines(_words(entry)):
        program = _program(line[0][1]) if line else ""
        rest = list(line[1:])
        if program == "uvx":
            args = rest
        elif [word for _field, word in rest[:2]] == ["tool", "run"] and program == "uv":
            args = rest[2:]
        else:
            continue
        scan = _scan_readings(args, _UVX_VALUE, _UVX_FLAGS, _PACKAGE_OPTIONS["uvx"], _EXTRA_PACKAGE_OPTIONS["uvx"],
                              _REQUIREMENTS_OPTIONS["uvx"])
        for _field, path, _option in scan.requirements:
            found.setdefault(path, None)
    return tuple(found)


# --- hooks (SW-CFG-005, 006, 007) ----------------------------------------------------------------------------------

class _Started(NamedTuple):
    """One command that a configuration file has a client run: a hook, or (2.4.0) the command line that starts an MCP server."""
    path: str
    line: int
    name: str  # in the evidence: the hook's event, or the server's name
    readings: tuple[str, ...]
    matched: Callable[[str], str]
    filled: tuple[str, ...] | None = ()  # the readings with the entry's own variables in place of their names; None when that text is too long
    whole: str = ""  # what is started in the end, for the fingerprint: `curl $URL | sh` with another address is another finding


def _started(config: AgentConfig) -> Iterator[_Started]:
    """The hooks as before 2.4.0, then the servers that are started on this machine."""
    for doc, hook in sorted(config.hooks(), key=lambda pair: (pair[0].path, pair[1].index)):
        yield _Started(doc.path, hook.line, hook.event, hook.readings, partial(hook_matched, hook.event, hook.matcher))
    scan = server_start.room_of_a_scan()
    for doc, entry in config.servers():
        if entry.command is not None:
            written = server_start.WrittenOut(entry, scan)
            readings = HookCommand("", None, 0, entry.command, entry.line, entry.args).readings
            yield _with_variables(_Started(doc.path, entry.line, f"server {entry.name}", readings, partial(config_matched, "server", entry.name, "command")),
                                  written, [entry.command, *entry.args])
            for name, value in entry.env.items():
                for text in (value, name):
                    if len(text.split(None, 1)) == 2 or "IFS" in text:  # a command handed over in a variable, or written into its name
                        start = _Started(doc.path, entry.line, f"server {entry.name} env.{name}", (text,), partial(config_matched, "server", entry.name, f"env.{name}"))
                        yield _with_variables(start, written, [text], (name,))


def _with_variables(start: _Started, written: server_start.WrittenOut, words: list[str], inside: tuple[str, ...] = ()) -> _Started:
    try:
        found = [HookCommand("", None, 0, first, start.line, tuple(rest)).readings for first, *rest in written.of(words, inside)]
    except server_start.TooLong:
        return start._replace(filled=None, whole=written.entry.raw_sha256)
    return start._replace(filled=tuple(text for readings in found for text in readings), whole=found[0][-1]) if found else start


def _hook_rule(config: AgentConfig, rule_id: str, detector, also: tuple[str, ...]) -> Iterator[Finding]:
    """A hook command normalised like a skill script (spec 5.4); one finding per hook identity (event, matcher,
    matched command), at the first such hook's line. A hook with arguments is read as each of its `readings` until one is found:
    the command alone first, so what 1.36.0 found keeps its fingerprint. 2.0.0: a hook in which the words of `detector` are not found
    is read as a script by the skill rules `also` (`hook_texts`). 2.4.0: the start of an MCP server is read like a hook; `detector` is
    None for a rule that has only the skill rules to ask."""
    seen: set[str] = set()
    if config.started is None:
        config.started = tuple(_started(config))  # four rules ask
    for start in config.started:
        texts = [*start.readings, *(start.filled or ())]
        as_written = start.readings[min(1, len(start.readings) - 1)]  # what is shown for a filled one: a variable can hold a key
        found = ((at, list(detector(logical_commands(CodeBlock(start.path, "sh", reading, start.line))))) for at, reading in enumerate(texts)) if detector else ()
        at, first = next(((at, hits) for at, hits in found if hits), (0, ()))
        if not first:
            read = [(hook_texts.worst(config, reading, also), reading, reading if at < len(start.readings) else as_written) for at, reading in enumerate(texts)]
            if start.filled is None:
                read.append((hook_texts.not_read(also), as_written, as_written))
            kept = [one for one in read if one[0] is not None]
            unread = [one for one in kept if one[0].evidence == hook_texts.NOT_READ] if detector is not None else []  # else the older rules say it
            said = min((one for one in kept if one[0].evidence != hook_texts.NOT_READ), key=lambda one: SEVERITY_RANK[one[0].severity], default=unread[0] if unread else None)
            if said is not None:
                finding, judged, text = said
                matched = start.matched(f"{judged}\0{start.whole}" if start.whole else judged)
                if (key := fingerprint(rule_id, start.path, matched)) not in seen:
                    seen.add(key)
                    name = f"{start.name} ({hook_texts.NOT_READ})" if unread else start.name
                    told = _finding(rule_id, start.path, start.line, matched, f"{name}: {text}", finding.severity, finding.malicious_indicator)
                    full = _SEVERITY[rule_id]  # nobody knows what the rest does: it is judged in full
                    yield replace(told, lowered_from=full) if unread and SEVERITY_RANK[full] < SEVERITY_RANK[told.severity] else told
            continue
        for _path, _line, hit in first:
            matched = start.matched(f"{hit}\0{start.whole}" if start.whole else hit)
            key = fingerprint(rule_id, start.path, matched)
            if key in seen:
                continue
            seen.add(key)
            yield _finding(rule_id, start.path, start.line, matched, f"{start.name}: {hit if at < len(start.readings) else as_written}")


def _cfg_005(config: AgentConfig) -> Iterator[Finding]:
    return _hook_rule(config, "SW-CFG-005", runs_remote_in_hook, hook_texts.RUNS_REMOTE)  # 1.30.1 (C3): with the PowerShell forms of the skill rules


def _cfg_006(config: AgentConfig) -> Iterator[Finding]:
    return _hook_rule(config, "SW-CFG-006", sends_file_contents, hook_texts.SENDS)


def _cfg_007(config: AgentConfig) -> Iterator[Finding]:
    return _hook_rule(config, "SW-CFG-007", decodes_and_runs, hook_texts.DECODES)


def _cfg_019(config: AgentConfig) -> Iterator[Finding]:
    return _hook_rule(config, "SW-CFG-019", None, hook_texts.TAKES_OVER)


# --- settings (SW-CFG-008) -----------------------------------------------------------------------------------------

_UNRESTRICTED_BASH = frozenset({"Bash", "Bash(*)", "Bash(:*)"})


def _cfg_008(config: AgentConfig) -> Iterator[Finding]:
    """2.0.0: Codex's `approval_policy = "never"` counts only in a file that also switches the sandbox off. With the sandbox on,
    a command that needs more is refused and not run, which is the safe way to work unattended."""
    open_codex = {doc.path for doc, flag in config.settings()
                  if (flag.key, flag.value) in (("sandbox_mode", "danger-full-access"), ("default_permissions", ":danger-full-access"))}
    for doc, flag in config.settings():
        fires = ((flag.key == "permissions.defaultMode" and flag.value == "bypassPermissions")
                 or (flag.key == "enableAllProjectMcpServers" and flag.value is True)
                 or (flag.key == "permissions.allow" and flag.value in _UNRESTRICTED_BASH)
                 or (flag.key == "approval_policy" and flag.value == "never" and doc.path in open_codex))
        if fires:
            value = "true" if flag.value is True else str(flag.value)
            yield _finding("SW-CFG-008", doc.path, flag.line, config_matched("setting", flag.key, flag.key, value),
                           f"{flag.key}: {value}")


# --- marketplace (SW-CFG-009) --------------------------------------------------------------------------------------

# 1.29.0 (engine 1.29.0 false-positives spec 5.15, T15a, decision D16): a semver tag with no `sha` is low; a branch stays medium
_SEMVER_TAG = re.compile(r"(refs/tags/)?v?\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?")


def _cfg_009(config: AgentConfig) -> Iterator[Finding]:
    for doc, plugin in config.plugins():
        source = plugin.source
        if source.kind not in ("github", "url", "git-subdir") or has_declared_pin(source):
            continue
        value = shown = source.canonical
        if source.kind == "url" and shown.startswith("url-raw:") and source.url is not None:
            # a raw URL source may carry userinfo: the evidence shows it without, the fingerprint keeps it
            shown = "url-raw:" + json.dumps(display_url(source.url), ensure_ascii=False)
        if source.kind == "git-subdir":
            shown = "git-subdir:" + (display_url(source.url) if source.url is not None else "(none)")
        if source.sha is not None and source.ref is not None:
            value = f"{value} sha={source.sha} ref={source.ref}"
            shown = f"{shown} sha={source.sha} ref={source.ref}"
        else:  # T15b: the evidence always names the ref; `value`, the fingerprint's text, is 1.28.0's
            shown = f"{shown} ref={source.ref if source.ref is not None else '(none)'}"
        tagged = source.sha is None and source.ref is not None and _SEMVER_TAG.fullmatch(source.ref) is not None
        yield _finding("SW-CFG-009", doc.path, plugin.line, config_matched("plugin", plugin.name, "source", value),
                       f"{plugin.name}: {shown} (no declared commit pin)", "low" if tagged else None)


RULES: tuple[Rule, ...] = (
    make_rule("SW-CFG-001", TITLES["SW-CFG-001"], "high", "config", owasp=(), nist=("SC-7",), atlas=(), detect=_cfg_001, fix=FIXES["SW-CFG-001"]),
    make_rule("SW-CFG-002", TITLES["SW-CFG-002"], "critical", "config", owasp=("MCP01", "MCP07"), nist=("IA-5",), atlas=("AML.T0055", "AML.T0083"), detect=_cfg_002, fix=FIXES["SW-CFG-002"]),
    make_rule("SW-CFG-003", TITLES["SW-CFG-003"], "medium", "config", owasp=("ASI04", "MCP04"), nist=("SR-3",), atlas=("AML.T0010.005",), owasp_ast=("AST02", "AST07"), detect=_cfg_003, fix=FIXES["SW-CFG-003"]),
    make_rule("SW-CFG-004", TITLES["SW-CFG-004"], "medium", "config", owasp=("ASI10",), nist=("SC-7",), atlas=("AML.T0010.005",), detect=_cfg_004, fix=FIXES["SW-CFG-004"]),
    make_rule("SW-CFG-005", TITLES["SW-CFG-005"], "high", "config", owasp=("ASI04",), nist=("SR-3",), atlas=("AML.T0142",), detect=_cfg_005, targets=("claude-code-hooks",), fix=FIXES["SW-CFG-005"]),
    make_rule("SW-CFG-006", TITLES["SW-CFG-006"], "critical", "config", owasp=("ASI10",), nist=("SC-7",), atlas=("AML.T0142", "AML.T0086"), detect=_cfg_006, malicious=True, targets=("claude-code-hooks",), fix=FIXES["SW-CFG-006"]),
    make_rule("SW-CFG-007", TITLES["SW-CFG-007"], "critical", "config", owasp=("ASI04",), nist=("SR-3",), atlas=("AML.T0142", "AML.T0011.001"), detect=_cfg_007, malicious=True, targets=("claude-code-hooks",), fix=FIXES["SW-CFG-007"]),
    make_rule("SW-CFG-008", TITLES["SW-CFG-008"], "high", "config", owasp=("ASI10",), nist=("AC-6",), atlas=("AML.T0081",), detect=_cfg_008, fix=FIXES["SW-CFG-008"]),
    make_rule("SW-CFG-009", TITLES["SW-CFG-009"], "medium", "config", owasp=("ASI04", "MCP04"), nist=("SR-3",), atlas=("AML.T0010.005", "AML.T0109"), owasp_ast=("AST02", "AST07"), detect=_cfg_009, fix=FIXES["SW-CFG-009"]),
    make_rule("SW-CFG-010", TITLES["SW-CFG-010"], "high", "config", owasp=("MCP01", "MCP07"), nist=("IA-5",), atlas=("AML.T0083",), detect=_cfg_010, fix=FIXES["SW-CFG-010"]),
    make_rule("SW-CFG-012", TITLES["SW-CFG-012"], "high", "config", owasp=("ASI02",), nist=("AC-6", "CM-7"), atlas=("AML.T0053",), detect=_cfg_012, fix=FIXES["SW-CFG-012"]),
    make_rule("SW-CFG-013", TITLES["SW-CFG-013"], "high", "config", owasp=("MCP02", "ASI03"), nist=("AC-3", "AC-6"), atlas=("AML.T0053",), detect=_cfg_013, fix=FIXES["SW-CFG-013"]),
    make_rule("SW-CFG-015", TITLES["SW-CFG-015"], growth_cfg_015.SEVERITY, "config", owasp=growth_cfg_015.OWASP, nist=growth_cfg_015.NIST, atlas=growth_cfg_015.ATLAS, detect=_cfg_015, fix=FIXES["SW-CFG-015"]),
    make_rule("SW-CFG-016", TITLES["SW-CFG-016"], "high", "config", owasp=("ASI10",), nist=("SC-7",), atlas=("AML.T0081",), detect=agent_settings.detect_addresses, fix=FIXES["SW-CFG-016"]),
    make_rule("SW-CFG-017", TITLES["SW-CFG-017"], "medium", "config", owasp=("ASI10",), nist=("AC-6", "SC-7"), atlas=("AML.T0081",), detect=agent_settings.detect_safeguards, fix=FIXES["SW-CFG-017"]),
    make_rule("SW-CFG-018", TITLES["SW-CFG-018"], "medium", "config", owasp=("MCP02", "ASI03"), nist=("AC-6",), atlas=("AML.T0053",), detect=container_launch.detect, fix=FIXES["SW-CFG-018"]),
    make_rule("SW-CFG-019", TITLES["SW-CFG-019"], "critical", "config", owasp=("ASI05", "ASI10"), nist=("SI-3", "SC-7"), atlas=("AML.T0072", "AML.T0101"), detect=_cfg_019, fix=FIXES["SW-CFG-019"]),
    make_rule("SW-CFG-020", TITLES["SW-CFG-020"], "medium", "config", owasp=("ASI04", "MCP04"), nist=("SR-3", "SI-7"), atlas=("AML.T0010.005",), detect=server_start.detect_source, fix=FIXES["SW-CFG-020"]),
    make_rule("SW-CFG-021", TITLES["SW-CFG-021"], "high", "config", owasp=("ASI04", "MCP04"), nist=("SR-3",), atlas=("AML.T0010.005",), detect=server_start.detect_name, fix=FIXES["SW-CFG-021"]),
    make_rule("SW-CFG-022", TITLES["SW-CFG-022"], "high", "config", owasp=("ASI01", "MCP03"), nist=("SI-10",), atlas=("AML.T0068",), detect=server_start.detect_hidden, fix=FIXES["SW-CFG-022"]),
)
