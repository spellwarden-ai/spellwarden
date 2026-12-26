"""SW-CFG-018 (2.0.0): an MCP server started with `docker run` or `podman run` whose options give up the isolation a container is
for. Read over the launch lines SW-CFG-003 reads (one wrapper level, a guard line as the command behind it), the options before the
image only. Medium: `--privileged`, the container engine's socket (a mount of it, of the folder it lies in, or `--use-api-socket`;
read-only does not help, since a socket is asked, not written), a capability that amounts to root on the host, the host's
processes or shared memory, a capability over the network or other processes, and a security profile that is switched off. Low: the
host's network, which most public files that use it need for a database or service of the same machine. So are a disk of the host as a device and its folder of devices as a mount.
None is high: about half of the public files with one of the worst say or show why they need it. `sudo docker run`, `docker compose run` and
`nerdctl run` are read like `docker run`. The host's root or home folder as a mount is SW-CFG-015's. One finding per server and option."""
from __future__ import annotations

import re
from collections.abc import Iterator, Sequence

from spellwarden_scan.evidence import bounded_evidence, fingerprint
from spellwarden_scan.model import Finding, Location

RULE_ID = "SW-CFG-018"
TITLE = "MCP server container started without its isolation"
_PER_SERVER = 20
_TRUE = frozenset({"", "1", "t", "true"})
_ROOT_CAPABILITIES = frozenset({"ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_RAWIO", "DAC_READ_SEARCH", "BPF"})
_WIDE_CAPABILITIES = frozenset({"SYS_PTRACE", "NET_ADMIN", "SYS_BOOT", "PERFMON"})
_SOCKET = re.compile(r"(?:^|[/\\])(?:docker|podman|containerd|crio|cri-dockerd)\.sock$|[/\\]pipe[/\\]docker_engine$", re.IGNORECASE)
_SOCKET_FOLDER = re.compile(r"/+(?:var/+)?run(?:/+(?:docker|podman|containerd))?/*")
_MOUNT_SOURCE = re.compile(r"(?:^|,)(?:src|source)=([^,]*)", re.IGNORECASE)
_DISK = re.compile(r"/dev(?:/(?:sd|hd|vd|xvd|nvme|mmcblk|dm-|mapper/|disk/|md\d|loop\d|sg\d|k?mem\b)\S*|/*)$")
_PROFILE_OFF = re.compile(r"(?:seccomp|apparmor|systempaths)[=:]unconfined|label[=:]disable", re.IGNORECASE)
_SHARED = {"--network": "network", "--net": "network", "--pid": "processes", "--ipc": "shared memory"}


def _host_side(option: str, value: str) -> str:
    if option == "--mount":
        source = _MOUNT_SOURCE.search(value)
        return source.group(1) if source else ""
    pipe = re.match(r"(?:\\\\|//)\.[\\/]pipe[\\/][^:]*", value)
    return pipe.group() if pipe else value.partition(":")[0]


def _judge(option: str, value: str) -> tuple[str, str] | None:
    """`(severity, what the option gives up)`, None for an option that gives up nothing."""
    if option == "--privileged" and value.lower() in _TRUE:
        return "medium", "every device and capability of the host"
    if option == "--use-api-socket" and value.lower() in _TRUE:
        return "medium", "control of the container engine, which is root on the host"
    if option in ("-v", "--volume", "--mount"):
        host = _host_side(option, value)
        if _SOCKET.search(host) or _SOCKET_FOLDER.fullmatch(host):
            return "medium", "control of the container engine, which is root on the host"
        if re.fullmatch(r"/+dev/*", host):
            return "medium", "the host's devices"
    if option == "--device" and _DISK.match(value.partition(":")[0]):
        return "medium", "a disk of the host"
    if option == "--cap-add":
        name = value.upper().removeprefix("CAP_")
        if name in _ROOT_CAPABILITIES:
            return "medium", "a capability that amounts to root on the host"
        if name in _WIDE_CAPABILITIES:
            return "medium", "a capability over the host's network or processes"
    if option in _SHARED and value.lower() == "host":
        return "low" if _SHARED[option] == "network" else "medium", f"the host's {_SHARED[option]}"
    if option == "--security-opt" and _PROFILE_OFF.fullmatch(value):
        return "medium", "the security profile of the container"
    return None


def options(words: Sequence[tuple[str, str]], values: frozenset[str], flags: frozenset[str]) -> Iterator[tuple[str, str, str]]:
    """`(field, option, value)` of every option before the image. After an option the table does not know, one word that is no
    option may be its value, so reading goes on behind it: what follows the image is then read as an option at worst, and an option
    of the engine is never missed."""
    from spellwarden_scan.rules.config import _takes_value

    index, unknown = 0, False
    while index < len(words):
        field, word = words[index]
        if word == "--":
            return
        if not word.startswith("-") or word == "-":
            if not unknown:
                return
            index, unknown = index + 1, False
            continue
        option, equals, value = word.partition("=")
        takes = _takes_value(word, values, flags)
        if not word.startswith("--") and len(word) > 2 and (at := word.find("v", 1)) > 0 and word[1:at].strip("dit") == "":
            option, value, takes = "-v", word[at + 1:], not word[at + 1:]  # `-v/host:/x`, `-itv /host:/x`
        elif takes is None:
            unknown = True
        if takes:
            value = words[index + 1][1] if index + 1 < len(words) else ""
        yield field, option, value
        index += 2 if takes else 1


def _without_sudo(line: list[tuple[str, str]], program) -> list[tuple[str, str]]:
    """The command behind `sudo` and its options (`sudo -n -u root docker run ...`)."""
    if not line or program(line[0][1]) not in ("sudo", "doas"):
        return line
    index = 1
    while index < len(line) and line[index][1].startswith("-"):
        index += 2 if line[index][1] in ("-u", "-g", "-h", "-p", "-C", "-T", "-r", "-t", "--user", "--group") else 1
    while index < len(line) and re.match(r"[A-Za-z_]\w*=", line[index][1]):
        index += 1
    return line[index:]


def detect(config) -> Iterator[Finding]:
    from spellwarden_scan.rules import config as c  # here: `config` imports this module

    for doc, entry in config.servers():
        if entry.command is None:
            continue
        found: dict[tuple[str, str], tuple[str, str]] = {}
        for _wrapper, line in c._launch_lines(c._words(entry)):
            line = _without_sudo(line, c._program)
            program = c._program(line[0][1]) if line else ""
            if program not in ("docker", "podman", "nerdctl", "docker-compose", "podman-compose"):
                continue
            run = c._container_run(program, line[1:]) if "compose" not in program else None
            if run is None:  # `docker compose [options] run [options] service`
                at = next((index for index, (_field, word) in enumerate(line) if word == "run"), 0)
                run = line[at + 1:] if at and any("compose" in word for _field, word in line[:at]) else None
            values, flags = (c._DOCKER_RUN_VALUE, c._DOCKER_RUN_FLAGS) if not program.startswith("podman") else (c._PODMAN_RUN_VALUE,
                                                                                                    c._PODMAN_RUN_FLAGS)
            for _field, option, value in options(run or (), values, flags):
                judged = _judge(option, value)
                if judged is not None:
                    found.setdefault((option, value), judged)
        for (option, value), (severity, gives) in list(found.items())[:_PER_SERVER]:
            shown = option + (f" {value}" if value else "")
            yield Finding(RULE_ID, severity, TITLE, Location(doc.path, entry.line),
                          bounded_evidence(f"{entry.name}: {shown} (gives the server {gives})" if option != "--security-opt" else f"{entry.name}: {shown} (switches off {gives})"),
                          fingerprint(RULE_ID, doc.path, c.config_matched("server", entry.name, option, value)), False)
