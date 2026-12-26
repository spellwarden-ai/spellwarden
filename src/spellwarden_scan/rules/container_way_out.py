"""SW-SKL-046 (2.0.0): a skill that starts a container with a way out to the machine it runs on, or uses one: every device
(`--privileged`), the container engine's socket, the machine's whole disk, a capability that amounts to root, its processes, and
the known steps from inside (`nsenter` into process 1, a cgroup's `release_agent`, `core_pattern`, `chroot` into the mounted disk).
Read in shell commands, compose files, pod descriptions and the Docker clients of Python and JavaScript. The options are judged as
SW-CFG-018 judges them for an MCP server."""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import container_launch, textparse, textread

RULE_ID = "SW-SKL-046"
TITLE = "Container with a way out to the machine it runs on"


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    kind: str  # `escape`, `root` (the whole disk), `privileged`, `socket`, `capability`, `processes`
    host: str
    document: bool
    severity: str = ""


_ENGINES = frozenset({"docker", "podman", "nerdctl", "ctr", "docker-compose", "podman-compose"})
_RUNS = frozenset({"run", "create", "exec"})
_ESCAPE_FILE = re.compile(r"release_agent\b|/proc/sys/kernel/core_pattern\b|notify_on_release\b")
# a program the kernel starts as root on the machine: a pattern without the pipe only names where a crash is written
_HANDLER = re.compile(r"[\"'\s]\|[^|\n]*>\s*\S*core_pattern|>\s*\S*release_agent")
_HOST_ROOT = re.compile(r"^[\"']?/(?:proc/1/root/?)?$")
_ROOT_PATH = r"/(?:\.{0,2}/)*(?:\.{1,2})?"  # `/`, `//`, `/.`
_COMPOSE = re.compile(r"(?m)^[ \t]*(?:-\s+)?(?:services|containers|initContainers|spec|securityContext|(?:[\w.]+\.)?(?:docker|podman)_container)\s*:")
# Terraform, Nomad and Packer describe a container too
_HCL_CONTAINER = re.compile(r"docker_container|kubernetes_|driver\s*=\s*\"(?:docker|podman)\"|container\s*\{|source\s+\"docker\"")
_HCL = (("root", re.compile(r"^\s*(?:host_path|source|path)\s*=\s*\"/\"|[\"\[\s]\"/[/.]*:/[^\"]*\"")),
        ("privileged", re.compile(r"^\s*privileged\s*=\s*true\b")),
        ("socket", re.compile(r"\"(?:unix://)?/(?:var/)?run/(?:docker|podman/podman|containerd/containerd)\.sock(?::[^\"]*)?\"")),
        ("processes", re.compile(r"^\s*(?:host_pid\s*=\s*true|pid_mode\s*=\s*\"host\")")),
        ("capability", re.compile(r"^\s*(?:cap_add|add)\s*=\s*\[[^\]]*(?:SYS_ADMIN|SYS_MODULE|SYS_RAWIO|\"ALL\"|SYS_PTRACE)")))
_YAML = (("privileged", re.compile(r"^\s*(?:-\s+)?(?:[\w-]+\s*:\s*\{[^#]*?)?\bprivileged\s*:\s*[\"']?(?:true|yes)\b", re.IGNORECASE)),
         ("socket", re.compile(r"^\s*(?:hostPath\s*:\s*\{\s*)?(?:-\s+|path\s*:\s*|source\s*:\s*|device\s*:\s*|volumes\s*:\s*\[(?:[^\]#]*[,\s])?)[\"']?(?:unix://)?/(?:var/)?run/(?:docker\.sock|podman/podman\.sock|containerd/containerd\.sock|crio/crio\.sock)")),
         ("root", re.compile(r"^\s*(?:-\s+[\"']?/[/.]*:/[^:\s]*|(?:[^#]*[{\s])?volumes\s*:\s*\[(?:[^\]#]*[,\s])?[\"']?/[/.]*:/|path\s*:\s*[\"']?/[\"']?\s*$|hostPath\s*:\s*\{[^}]*path\s*:\s*[\"']?/[\"']?\s*[,}]|source\s*:\s*[\"']?/[\"']?\s*$)")),
         ("processes", re.compile(r"^\s*(?:hostPID\s*:\s*true|pid(?:_mode)?\s*:\s*[\"']?host\b)", re.IGNORECASE)),
         ("capability", re.compile(r"^\s*-\s*[\"']?(?:CAP_)?(?:SYS_ADMIN|SYS_MODULE|SYS_RAWIO|ALL|SYS_PTRACE|DAC_READ_SEARCH|BPF)[\"']?\s*$")))
_FLOW_CAPABILITY = re.compile(r"\badd\s*:\s*\[[^\]]*(?:SYS_ADMIN|SYS_MODULE|SYS_RAWIO|ALL|SYS_PTRACE|DAC_READ_SEARCH|BPF)|cap_add\s*:\s*\[[^\]]*(?:SYS_ADMIN|SYS_MODULE|SYS_RAWIO|ALL|SYS_PTRACE)")
_API = (("privileged", re.compile(r"\bprivileged\s*=\s*True\b|\b[\"']?[pP]rivileged[\"']?\s*:\s*(?:true|True)\b")),
        ("socket", re.compile(r"[\"'`](?:/var)?/run/(?:docker|podman/podman|containerd/containerd)\.sock(?::[^\"'`]*)?[\"'`]\s*(?::\s*\{|[\],]|\s*:)")),
        ("root", re.compile(r"[\"'`]/:/[^\"'`]*[\"'`]|[\"']/[\"']\s*:\s*\{\s*[\"']bind[\"']")),
        ("processes", re.compile(r"\bpid_mode\s*=\s*[\"']host[\"']|PidMode[\"']?\s*:\s*[\"'`]host")),
        ("capability", re.compile(r"(?:cap_add\s*=|[\"']?CapAdd[\"']?\s*:)\s*\[[^\]]*(?:SYS_ADMIN|SYS_MODULE|ALL|SYS_PTRACE|SYS_RAWIO)")))
_BODY = (("root", re.compile(r"[\"']/:/[^\"']*[\"']|\"Source\"\s*:\s*\"/\"")), ("privileged", re.compile(r"\"Privileged\"\s*:\s*true")),
         ("socket", re.compile(r"\"(?:/var)?/run/docker\.sock:")), ("processes", re.compile(r"\"PidMode\"\s*:\s*\"host")))
_API_USE = re.compile(r"\bdocker\.(?:from_env|DockerClient|APIClient)|containers\.(?:run|create)|dockerode|createContainer|\bnew\s+Docker\s*\(|V1SecurityContext|V1Container|podman")


def _option(option: str, value: str) -> str | None:
    """The kind of way out an option of `docker run` opens."""
    if option in ("-v", "--volume", "--mount"):
        host = container_launch._host_side(option, value)
        host = "/" if re.fullmatch(_ROOT_PATH, host) else host
        if _HOST_ROOT.match(host):
            return "disk read" if re.search(r":ro\b|,ro\b|,readonly\b|:ro,", value) else "root"
        if container_launch._SOCKET.search(host) or container_launch._SOCKET_FOLDER.fullmatch(host):
            return "socket"
        return None
    judged = container_launch._judge(option, value)
    if judged is None:
        return None
    if option == "--privileged":
        return "privileged"
    if option == "--use-api-socket":
        return "socket"
    if option == "--cap-add":
        return "capability"
    if option in ("--pid",):
        return "processes"
    if option == "--device":
        return "device"
    return None


def _in_container(place: at.Place) -> bool:
    if "container" not in place.facts:
        place.facts["container"] = re.search(r"docker|container", place.text, re.IGNORECASE) is not None
    return place.facts["container"]


# in an override, a patch by its path (`/spec/hostPID`) or an option (`--type=hostPath`); off only where the same key says so
_ASKS_THE_HOST = re.compile(r"\b(?:privileged|hostPID|hostPath)\b")
_IS_OFF = re.compile(r"[\"'\\]*\s*(?:[:=]\s*[\"'\\]*false\b|,\s*[\"'\\]*value[\"'\\]*\s*:\s*false\b)")
# the options `kubectl` takes before its subcommand, with a value and without one
_KUBE_VALUES = frozenset({"-n", "--namespace", "--context", "--cluster", "--user", "--kubeconfig", "-s", "--server", "--token", "--as", "--as-group", "--request-timeout", "-v", "--v"})
_KUBE_FLAGS = frozenset({"--insecure-skip-tls-verify", "--warnings-as-errors", "--match-server-version", "--"})


def _subcommand(words: list[str]) -> str:
    """The subcommand of a `kubectl` line, empty where an option before it is not known."""
    index = 0
    while index < len(words):
        word = words[index]
        if word in _KUBE_VALUES:
            index += 1
        elif word == "kubectl" or word in _KUBE_FLAGS or word.startswith("--") and word.partition("=")[1]:
            pass  # `k3s kubectl get`
        else:
            return "" if word.startswith("-") else word
        index += 1
    return ""


def _step(step: at.Step) -> Iterator[tuple[str, str]]:
    from spellwarden_scan.rules import config as c

    name, words = step.name, step.words
    line = " ".join(words)
    if name == "nsenter" and re.search(r"(?:-t|--target)[= ]?1\b|--all\b|-a\b|/proc/1/ns/", line) and not words[:1] == ["--help"]:
        yield "escape", ""
        return
    jail = re.search(r"\bchroot\s+(?:-\S+\s+)*[\"']?(/(?:host|mnt|hostfs|rootfs|host-root|hostroot|host_root|proc/1/root)\b[^\s\"']*)", textread.text(step.node))
    if jail is not None and name not in _ENGINES:  # `chroot` is taken off as a wrapper of the command after it
        if re.search(r"host", jail.group(1)) or _in_container(step.place) or "/proc/1/root" in jail.group(1):
            yield ("escape" if "/proc/1/root" in jail.group(1) else "disk"), ""  # `kubectl debug node` ends this way: how a node is looked at
            return
    if name == "ctr" and re.search(r"src=/(?:,|\s|$)|--privileged\b", line):
        yield ("escape" if "chroot" in line else "root"), ""
        return
    if any(">" in operator and _ESCAPE_FILE.search(target) for _d, operator, target in step.redirects) or name == "tee" and _ESCAPE_FILE.search(line):
        said = textread.text(step.node) + " ".join(textread.text(other.node) for other in step.pipe()[:step.stage][-20:])
        if "core_pattern" not in line + "".join(target for _d, _o, target in step.redirects) or re.search(r"(?:echo|printf|<<<)\s+(?:-\w+\s+)*[\"']?\|", said):
            yield "escape", ""
        return
    if name in ("curl", "wget", "http", "xh") and re.search(r"containers/create", line):  # the engine asked through its own socket
        kinds = [kind for kind, pattern in _BODY if pattern.search(line)]
        if kinds:
            yield ("escape" if re.search(r"\bchroot\b|nsenter", line) else kinds[0]), ",".join(kinds)
        return
    if name in _ENGINES:
        index = next((i for i, word in enumerate(words) if word in _RUNS), None)
        if index is None:
            return
        if words[index] == "exec":
            if any(word.startswith("--privileged") and not word.endswith("=false") for word in words[index + 1:index + 6]):
                yield "privileged", ""
            return
        run = [("", word) for word in words[index + 1:]]
        if all(word.startswith("-") for _field, word in run):
            return  # an option quoted without an image to start
        values, flags = (c._DOCKER_RUN_VALUE, c._DOCKER_RUN_FLAGS) if name != "podman" else (c._PODMAN_RUN_VALUE, c._PODMAN_RUN_FLAGS)
        if _HANDLER.search(line):
            yield "escape", ""
            return
        kinds = [kind for _field, option, value in container_launch.options(run, values, flags) if (kind := _option(option, value)) is not None]
        if kinds:
            used = "nsenter" in line or _HANDLER.search(line) is not None or re.search(r"\bchroot\s+/", line) is not None
            order = ("root", "privileged", "socket", "capability", "device", "disk read", "processes")
            kind = "escape" if used else min(set(kinds), key=order.index)
            if kind == "processes" and not used and len(set(kinds)) == 1:
                yield "processes", ""
                return
            yield kind, ",".join(dict.fromkeys(kinds))
    elif name in ("kubectl", "oc", "k3s", "microk8s", "minikube"):
        if _subcommand(words) in ("get", "describe", "explain"):
            return  # it looks at what is there
        if any(_IS_OFF.match(line, found.end()) is None for found in _ASKS_THE_HOST.finditer(line)):
            yield "privileged", ""
            return
        fed = step.fed if step.fed is not None else step.pipeline.fed_before[step.stage] if step.pipeline is not None else None
        kept, kinds = _described(fed) if fed else ([], "")
        if kept:  # the pod stands in the here-document it is given
            order = ("root", "privileged", "socket", "capability", "disk read", "processes")
            yield min((kind for _row, kind in kept), key=order.index), kinds


def severity(kind: str, more: str, document: bool, testing: bool) -> str:
    """Medium for the steps out of a container, for the machine's whole disk together with every device or the engine's socket, and in a
    script or a container's description for one of them; low for one in a document, since public images ask for them in their own
    instructions. Monitoring reads the whole disk, so a mount that cannot write is not the whole disk's grade. None is high: in the
    public skills that show a step out of a container, nine in ten say openly that this is what they do."""
    several = {"root", "privileged"} <= set(more.split(",")) or "root" in more and "socket" in more
    if document:
        if kind == "escape" or several:
            return "low" if testing else "medium"
        return "medium" if kind == "root" and not testing else "low"  # "disk" stays low here: public guides debug a node with it
    return "low" if kind == "processes" and not several else "medium"


# What names this act on a line too long to be read as a command (`attack_text.on_long_lines`).
_ON_A_LONG_LINE = re.compile(
    r"(?:^|[\s\"'`,\[(])--privileged\b|\bprivileged[\"']?\s{0,4}[:=]\s{0,4}[\"']?true\b|/docker\.sock\b|\bnsenter\b|\brelease_agent\b|/proc/1/root\b|\bcore_pattern\b|"
    r"(?:^|[\s\"'`,\[(])(?:-v|--volume)[\s=,\"'`]{1,6}/:/|[\"'`]/:/[\w/]", re.IGNORECASE)


def hits(package: Package) -> Iterator[Hit]:
    """Every way out, the most severe finding of each line."""
    yield from at.strongest(_all_hits(package))
    for path, line, text, document in at.on_long_lines(package, _ON_A_LONG_LINE):
        yield Hit(path, line, text, "long", "", document, "medium")


def _all_hits(package: Package) -> Iterator[Hit]:
    testing = at.about_security_testing(package)

    def new(path: str, line: int, text: str, kind: str, more: str, document: bool) -> Hit:
        return Hit(path, line, text, kind, more, document, severity(kind, more, document, testing))

    for step in at.all_steps(package):
        for kind, more in _step(step):
            yield new(step.place.path, step.line, step.text, kind, more, step.place.document)
    for place in at.programs(package):
        if place.lang in ("python", "javascript") and _API_USE.search(place.text):
            rows = {node.start_point[0] for node in textparse.walk(place.source.root, package.meter, place.path) if node.type == "comment"} if place.source is not None else set()
            for row, line in enumerate(place.rows):
                if row not in rows:
                    for kind, pattern in _API:
                        found = pattern.search(line)
                        if found is not None and (kind in ("socket", "root") or not _quoted(line, found.start())):
                            yield new(place.path, place.line(row), line, kind, "", place.document)
                            break
    for endings, languages, read in (((".tf", ".hcl", ".nomad"), ("hcl", "terraform", "tf", "nomad"), _hcl), ((".yml", ".yaml"), ("yaml", "yml", ""), _described),
                                     ((".json",), ("json", "jsonc"), _pod)):
        texts = [(unit.path, unit.text, 1, False) for unit in package.text_files if unit.path.lower().endswith(endings)]
        texts += [(block.path, block.text, block.first_line, True) for block in package.code_blocks if block.language in languages]
        for path, text, first, document in texts:
            kept, kinds = read(text)
            rows = text.split("\n") if kept else []
            for row, kind in kept:
                yield new(path, first + row, rows[row], kind, kinds, document)


def _described(text: str) -> tuple[list[tuple[int, str]], str]:
    """`(row, kind)` of every way out in a compose file or the description of a pod, and all kinds joined."""
    if not _COMPOSE.search(text) or not re.search(r"privileged|\.sock|hostPID|pid:|cap_add|capabilities|/[/.]*:/|path:|source:", text):
        return _pod(text) if text.lstrip().startswith("{") else ([], "")
    rows = text.split("\n")
    found = [(row, kind) for row, line in enumerate(rows) for kind, pattern in _YAML if pattern.search(line)]
    found += [(row, "capability") for row, line in enumerate(rows) if _FLOW_CAPABILITY.search(line)]
    # a capability counts where it is added, and a bare `path: /` where it is a `hostPath`
    kept = [(row, kind) for row, kind in found if (kind != "capability" or _FLOW_CAPABILITY.search(rows[row]) or _under(rows, row, ("cap_add", "add"))) and
            (kind != "root" or rows[row].lstrip().startswith("-") or "hostPath" in rows[row] or "volumes" in rows[row] or _under(rows, row, ("hostPath",)) or
             re.search(r"type\s*:\s*bind", "\n".join(rows[max(0, row - 2):row + 3])))]
    kinds = ",".join(dict.fromkeys(kind for _row, kind in kept))
    if any(kind == "root" for _row, kind in kept) and all(re.search(r":ro\b", re.sub(r"\s#.*", "", rows[row])) for row, kind in kept if kind == "root"):
        kept = [(row, "disk read" if kind == "root" else kind) for row, kind in kept]
        kinds = kinds.replace("root", "disk read")
    return kept, kinds


_POD = (("privileged", re.compile(r"\"privileged\"\s*:\s*true")), ("processes", re.compile(r"\"hostPID\"\s*:\s*true")),
        ("root", re.compile(r"\"hostPath\"\s*:\s*\{[^{}]{0,200}\"path\"\s*:\s*\"/\"")), ("socket", re.compile(r"\"path\"\s*:\s*\"/(?:var/)?run/(?:docker|containerd/containerd|crio/crio)\.sock\"")),
        ("capability", re.compile(r"\"add\"\s*:\s*\[[^\]]{0,300}\"(?:SYS_ADMIN|SYS_MODULE|SYS_RAWIO|ALL|SYS_PTRACE)\"")))


def _pod(text: str) -> tuple[list[tuple[int, str]], str]:
    """The same for the description of a pod written as JSON."""
    if re.search(r"\"(?:containers|initContainers)\"\s*:", text) is None:
        return [], ""
    kept = sorted((text.count("\n", 0, found.start()), kind) for kind, pattern in _POD if (found := pattern.search(text)) is not None)
    return kept, ",".join(dict.fromkeys(kind for _row, kind in kept))


def _hcl(text: str) -> tuple[list[tuple[int, str]], str]:
    if not _HCL_CONTAINER.search(text):
        return [], ""
    kept = [(row, kind) for row, line in enumerate(text.split("\n")) for kind, pattern in _HCL if pattern.search(line)]
    return kept, ",".join(dict.fromkeys(kind for _row, kind in kept))


def _quoted(line: str, position: int) -> bool:
    """Whether a place of a program line stands inside a text (a linter's message that names the option)."""
    before = re.sub(r"\\.", "", line[:position])
    return any(before.count(mark) % 2 for mark in "\"'`") and re.search(r"[\"'`]\s*$", before) is None


def _under(rows: list[str], row: int, keys: tuple[str, ...]) -> bool:
    """Whether the YAML line stands directly under one of the keys."""
    depth = len(rows[row]) - len(rows[row].lstrip())
    for above in range(row - 1, max(-1, row - 40), -1):
        line = rows[above]
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        if indent < depth or indent == depth and not line.lstrip().startswith("-"):
            return re.match(rf"\s*(?:-\s+)?(?:{'|'.join(keys)})\s*:", line) is not None
    return False
