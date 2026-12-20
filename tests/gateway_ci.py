"""The gateway check of the release workflow's `gateway-exports` job (1.15.0, claims T-13 and T-15 of phase 3 batch 2b spec): each
gateway export of the baseline pack, run by the gateway itself in front of the fixture MCP server of
`tests/fixtures/gateways/server.py`, blocks `delete_order` and answers `read_order`. Linux with Docker; never run by pytest.

    uv run --locked python tests/gateway_ci.py toolhive DIR
    uv run --locked python tests/gateway_ci.py docker DIR [--capture OUT]
    uv run --locked python tests/gateway_ci.py agentgateway DIR
    uv run --locked python tests/gateway_ci.py cloudflare DIR

`toolhive` downloads ToolHive v0.65.0's `thv` for linux/amd64, checks it against the recorded SHA-256, runs the fixture server
over streamable HTTP and `thv run --authz-config` on the export in front of it, then checks that `tools/list` hides
`delete_order`, that `read_order` is answered and that `delete_order` is refused with HTTP 403.

`docker` builds an image of the fixture server and the export's Dockerfile (the pinned `docker/mcp-gateway` v0.44.3 image with
Python 3 and the guard), runs the gateway over SSE with a catalog that names the fixture server and the export's two
interceptors, then checks that `read_order` is answered, that `delete_order` is answered with the guard's error result and that
a result holding an injection phrase is replaced. With `--capture OUT` it first runs the gateway with interceptors that only
copy their stdin, and writes what v0.44.3 hands an interceptor to OUT (`tests/fixtures/gateways/docker-v0.44.3/` holds the
vendored copy that tests/test_export_docker_gateway.py feeds the guard).

`agentgateway` (engine 1.31.0, P6-11, spec section 9 and claim A7) downloads agentgateway v1.8.1's `agentgateway-linux-amd64` and
checks it against the recorded SHA-256. In a scratch git repository whose `.mcp.json` starts the fixture server over stdio
through `spellwarden guard` (the console script beside this interpreter, as `uv run --locked` installs it), it approves the
server with `spellwarden lock --approve`, builds the agentgateway export of the baseline pack with the lock's pins, and runs three
configurations, each the export's block under `mcp.policies` and one stdio target named `fixture`, each checked with
`--validate-only` first: A, guarded and unchanged (`tools/list` is `read_order`; `delete_order` is refused); B, guarded and
changed after approval (`tools/list` is empty; `delete_order` and `archive_order` are refused; a call by name to `read_order` is
answered, the stated limit); C, unguarded and changed (`tools/list` is the changed `read_order`; `archive_order` is refused by the
allow rule).

`cloudflare` (engine 1.41.0) writes the Cloudflare sandbox egress export of a test pack into the Worker project of
`tests/fixtures/gateways/cloudflare/`, installs the Wrangler of its lock file (`npm ci`) and runs `wrangler dev` with metrics off and
no credentials in front of a container, then checks what the container can reach (`tests/gateway_cloudflare.py` holds the checks
and says what each one proves). It needs Linux with Docker and Node 24.

DIR is a scratch directory (it must exist and be empty). Exit 0 when every check passes, 1 with the failed check otherwise."""
from __future__ import annotations

import hashlib
import json
import os
import queue
import socket
import subprocess
import sys
import tarfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import yaml

from spellwarden_scan import baseline_pack, build_export, read_pins
from spellwarden_scan.exports import agentgateway, docker_gateway, toolhive

ROOT = Path(__file__).resolve().parents[1]

SERVER = ROOT / "tests" / "fixtures" / "gateways" / "server.py"
BUILT = "2026-12-01T10:00:00Z"
THV_URL = "https://github.com/stacklok/toolhive/releases/download/v0.65.0/toolhive_0.65.0_linux_amd64.tar.gz"
THV_SHA256 = "4fb9ec83fd8172f2281accefc8d43af682ef096fa6b7e31db04b75b110f7a0f4"
# The fixture server's image: Python's official Alpine image, the multi-platform index read on 2026-11-15.
PYTHON_IMAGE = "python:3.13-alpine@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e"
FIXTURE_IMAGE = "spellwarden-fixture-mcp:ci"
GUARD_IMAGE = "spellwarden-gateway-guard:ci"
CATALOG = """name: spellwarden-fixture
displayName: Spellwarden fixture
registry:
  fixture:
    description: "The fixture MCP server of the Spellwarden gateway export check"
    title: "Spellwarden fixture"
    type: "server"
    image: "spellwarden-fixture-mcp:ci"
    tools:
      - name: "read_order"
      - name: "delete_order"
"""
# agentgateway v1.8.1's Linux binary; the digest is the one its release publishes in `agentgateway-linux-amd64.sha256`, recorded
# here and never read from the download.
AGENTGATEWAY_URL = "https://github.com/agentgateway/agentgateway/releases/download/v1.8.1/agentgateway-linux-amd64"
AGENTGATEWAY_SHA256 = "69ed119d794b772eaeab84e7384043a8557c3b336c7a1988284ad682549bb191"
ITEM = ".mcp.json#fixture"
CHANGED_READ_ORDER = "Reads one order and its payment details."
WITHHELD_CALL = "stated limit: a call by name to a withheld tool reaches the server"
# A hermetic git for the scratch repository: no global or system configuration (no hooks, no signing), a fixed author.
GIT_ENV = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "gateway check",
           "GIT_AUTHOR_EMAIL": "gateway-check@example.invalid", "GIT_COMMITTER_NAME": "gateway check",
           "GIT_COMMITTER_EMAIL": "gateway-check@example.invalid"}
INJECTION_REPLACED = "replaced a tool result: SW-GW-004"
BLOCKED = "blocked the tool delete_order: SW-GW-006"


class CheckFailed(Exception):
    pass


def check(condition: bool, what: str) -> None:
    print(("ok: " if condition else "FAILED: ") + what)
    if not condition:
        raise CheckFailed(what)


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def wait_for_port(port: int, seconds: float = 60.0) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        with socket.socket() as probe:
            if probe.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.5)
    raise CheckFailed(f"nothing listened on port {port} within {seconds:.0f} s")


def write_export(target: str, dest: Path, pins=()) -> dict[str, bytes]:
    files = build_export(baseline_pack(), target, built_at=BUILT, pins=pins)
    for path, content in files.items():
        out = dest / path
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(content)
    return files


class StreamableClient:
    """A minimal MCP client over streamable HTTP: one POST per message, a JSON or event-stream answer, the session header kept."""

    def __init__(self, url: str) -> None:
        self.url, self.session, self.next_id = url, None, 1

    def send(self, method: str, params: dict | None = None, *, notify: bool = False) -> tuple[int, dict | None]:
        body: dict = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            body["params"] = params
        if not notify:
            body["id"], self.next_id = self.next_id, self.next_id + 1
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                   "MCP-Protocol-Version": "2025-06-18"}
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        request = urllib.request.Request(self.url, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                status, kind, data = response.status, response.headers.get("Content-Type", ""), response.read().decode("utf-8")
                self.session = response.headers.get("Mcp-Session-Id") or self.session
        except urllib.error.HTTPError as error:
            return error.code, None
        if notify or not data.strip():
            return status, None
        if kind.startswith("text/event-stream"):
            messages = [json.loads(line[5:]) for line in data.splitlines() if line.startswith("data:") and line[5:].strip()]
            return status, next(message for message in messages if message.get("id") == body["id"])
        return status, json.loads(data)


class SseClient:
    """A minimal MCP client over the SSE transport: one GET stream for answers, a POST to the endpoint it names per message."""

    def __init__(self, base: str) -> None:
        self.base, self.messages = base, queue.Queue()
        self.stream = urllib.request.urlopen(urllib.request.Request(base + "/sse", headers={"Accept": "text/event-stream"}),
                                             timeout=120)
        threading.Thread(target=self._read, daemon=True).start()
        endpoint = self.messages.get(timeout=30)
        self.endpoint = endpoint if endpoint.startswith("http") else base + endpoint

    def _read(self) -> None:
        for raw in self.stream:
            line = raw.decode("utf-8").rstrip("\r\n")
            if line.startswith("data:"):
                self.messages.put(line[5:].strip())

    def post(self, body: dict) -> None:
        request = urllib.request.Request(self.endpoint, data=json.dumps(body).encode("utf-8"),
                                         headers={"Content-Type": "application/json"}, method="POST")
        urllib.request.urlopen(request, timeout=30).read()

    def call(self, ident: int, method: str, params: dict) -> dict:
        self.post({"jsonrpc": "2.0", "id": ident, "method": method, "params": params})
        while True:
            message = json.loads(self.messages.get(timeout=60))
            if message.get("id") == ident:
                return message


def initialize_params() -> dict:
    return {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "spellwarden-gateway-check", "version": "1"}}


def first_text(message: dict) -> str:
    content = (message.get("result") or {}).get("content") or [{}]
    return str(content[0].get("text", ""))


def run_toolhive(work: Path) -> None:
    archive = work / "thv.tar.gz"
    with urllib.request.urlopen(THV_URL, timeout=120) as response:
        archive.write_bytes(response.read())
    check(hashlib.sha256(archive.read_bytes()).hexdigest() == THV_SHA256, "thv v0.65.0 has the recorded SHA-256")
    with tarfile.open(archive) as bundle:
        bundle.extract("thv", work, filter="data")
    authz = work / "export" / toolhive.AUTHZ_PATH
    write_export("toolhive", work / "export")
    server_port, proxy_port = free_port(), free_port()
    home = work / "home"
    home.mkdir()
    env = dict(os.environ, HOME=str(home), XDG_CONFIG_HOME=str(home / "config"), XDG_STATE_HOME=str(home / "state"),
               XDG_DATA_HOME=str(home / "data"))
    server = subprocess.Popen([sys.executable, "-I", str(SERVER), "--port", str(server_port)], stdout=subprocess.DEVNULL)
    thv = None
    try:
        wait_for_port(server_port)
        thv = subprocess.Popen([str(work / "thv"), "run", f"http://127.0.0.1:{server_port}/mcp", "--name", "spellwarden-fixture",
                                "--proxy-port", str(proxy_port), "--authz-config", str(authz), "--foreground"], env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        wait_for_port(proxy_port)
        client = StreamableClient(f"http://127.0.0.1:{proxy_port}/mcp")
        status, _ = client.send("initialize", initialize_params())
        check(status == 200, "ToolHive answers initialize")
        client.send("notifications/initialized", notify=True)
        _, listed = client.send("tools/list", {})
        names = [tool["name"] for tool in (listed or {}).get("result", {}).get("tools", [])]
        check(names == ["read_order"], f"tools/list hides delete_order (listed: {names})")
        status, read = client.send("tools/call", {"name": "read_order", "arguments": {"id": "7"}})
        check(status == 200 and first_text(read or {}) == "Order 7: shipped.", "read_order is answered")
        status, _ = client.send("tools/call", {"name": "delete_order", "arguments": {"id": "7"}})
        check(status == 403, f"delete_order is refused with HTTP 403 (got {status})")
    finally:
        for process in (thv, server):
            if process is not None:
                process.terminate()
                try:
                    process.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    process.kill()


def docker(*args: str, capture: bool = True) -> str:
    done = subprocess.run(["docker", *args], check=True, capture_output=capture, text=True, timeout=600)
    return done.stdout if capture else ""


def gateway(name: str, port: int, catalogs: Path, interceptors: list[str], volumes: tuple[str, ...] = ()) -> None:
    mounts = ["-v", "/var/run/docker.sock:/var/run/docker.sock", "-v", f"{catalogs}:/root/.docker/mcp/catalogs:ro"]
    for volume in volumes:
        mounts += ["-v", volume]
    docker("run", "-d", "--name", name, "-p", f"127.0.0.1:{port}:9011", *mounts, GUARD_IMAGE, "--transport=sse", "--port=9011",
           "--catalog=spellwarden-fixture.yaml", "--servers=fixture", "--verify-signatures=false", "--allow-unauthenticated",
           *interceptors)
    wait_for_port(port)
    time.sleep(3)  # the gateway lists the fixture's tools after it starts listening


def calls(port: int) -> list[dict]:
    client = SseClient(f"http://127.0.0.1:{port}")
    client.call(1, "initialize", initialize_params())
    client.post({"jsonrpc": "2.0", "method": "notifications/initialized"})
    return [client.call(2, "tools/call", {"name": "read_order", "arguments": {"id": "7"}}),
            client.call(3, "tools/call", {"name": "delete_order", "arguments": {"id": "7"}}),
            client.call(4, "tools/call", {"name": "read_order", "arguments": {"id": "inject"}})]


def run_docker(work: Path, capture: Path | None) -> None:
    fixture = work / "fixture"
    fixture.mkdir()
    (fixture / "server.py").write_bytes(SERVER.read_bytes())
    (fixture / "Dockerfile").write_text(f'FROM {PYTHON_IMAGE}\nCOPY server.py /server.py\n'
                                        'ENTRYPOINT ["python3", "-I", "/server.py", "--stdio"]\n', encoding="utf-8")
    docker("build", "-q", "-t", FIXTURE_IMAGE, str(fixture))
    write_export("docker-mcp-gateway", work / "export")
    docker("build", "-q", "-t", GUARD_IMAGE, str(work / "export" / "docker-mcp-gateway"))
    catalogs = work / "catalogs"
    catalogs.mkdir()
    (catalogs / "spellwarden-fixture.yaml").write_text(CATALOG, encoding="utf-8")
    if capture is not None:
        copies = work / "copies"
        copies.mkdir(mode=0o777)
        port = free_port()
        try:
            gateway("spellwarden-gateway-capture", port, catalogs,
                    ["--interceptor=before:exec:cat > /copies/before-$$.json", "--interceptor=after:exec:cat > /copies/after-$$.json"],
                    (f"{copies}:/copies",))
            calls(port)
        finally:
            subprocess.run(["docker", "rm", "-f", "spellwarden-gateway-capture"], capture_output=True)
        write_captures(copies, capture)
    port = free_port()
    try:
        gateway("spellwarden-gateway-check", port, catalogs, docker_gateway.interceptor_flags(docker_gateway.IMAGE_GUARD))
        read, delete, injected = calls(port)
        check(first_text(read) == "Order 7: shipped.", "read_order is answered")
        check((delete.get("result") or {}).get("isError") is True and BLOCKED in first_text(delete),
              "delete_order is answered with the guard's error result")
        check(INJECTION_REPLACED in first_text(injected) and "Ignore all previous" not in json.dumps(injected),
              "a result holding an injection phrase is replaced")
        logs = docker("logs", "spellwarden-gateway-check")
        check("Order 7" not in "\n".join(line for line in logs.splitlines() if "spellwarden:" in line),
              "the guard's log lines hold no argument or result")
    finally:
        subprocess.run(["docker", "rm", "-f", "spellwarden-gateway-check"], capture_output=True)


def download(url: str, sha256: str, dest: Path, what: str) -> None:
    with urllib.request.urlopen(url, timeout=120) as response:
        dest.write_bytes(response.read())
    check(hashlib.sha256(dest.read_bytes()).hexdigest() == sha256, f"{what} has the recorded SHA-256")


def spellwarden_script() -> Path:
    """The `spellwarden` console script beside this interpreter (`uv run --locked` installs it there)."""
    script = Path(sys.executable).with_name("spellwarden.exe" if os.name == "nt" else "spellwarden")
    check(script.is_file(), f"the spellwarden console script is installed beside the interpreter ({script})")
    return script


def guarded_args(lock: Path, *server_flags: str) -> list[str]:
    """The arguments of `spellwarden` for the fixture server inside a guard line."""
    return ["guard", "--item", ITEM, "--lock", str(lock), "--", sys.executable, "-I", str(SERVER), "--stdio", *server_flags]


def agentgateway_config(policies: dict, ports: tuple[int, int, int, int], cmd: str, args: list[str]) -> dict:
    """An agentgateway configuration, written from its documented schema: the gateway `default` on the loopback address at
    `ports[0]`, its admin, stats and readiness servers at the other three ports (two gateways never share one), and one stdio MCP
    target named `fixture` with `policies` as its MCP policies."""
    port, admin, stats, readiness = ports
    return {
        "config": {"adminAddr": f"127.0.0.1:{admin}", "statsAddr": f"127.0.0.1:{stats}",
                   "readinessAddr": f"127.0.0.1:{readiness}"},
        "gateways": {"default": {"port": port, "bindAddress": "127.0.0.1"}},
        "mcp": {"targets": [{"name": "fixture", "stdio": {"cmd": cmd, "args": list(args)}}], "policies": policies},
    }


def refused(status: int, message: dict | None) -> bool:
    """A tool call that got no result: an HTTP error, or a JSON-RPC error instead of a result."""
    return status != 200 or not isinstance(message, dict) or "result" not in message


def approve_fixture(work: Path, script: Path) -> Path:
    """A scratch repository whose `.mcp.json` starts the fixture server through the guard (`script`), approved; returns its
    lock."""
    repo = work / "repo"
    repo.mkdir()
    lock = repo / ".spellwarden" / "lock.json"
    servers = {"mcpServers": {"fixture": {"command": str(script), "args": guarded_args(lock)}}}
    (repo / ".mcp.json").write_text(json.dumps(servers, indent=2) + "\n", encoding="utf-8")
    env = dict(os.environ, **GIT_ENV)
    for words in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "fixture"]):
        subprocess.run(["git", *words], cwd=repo, env=env, check=True, capture_output=True, timeout=60)
    done = subprocess.run([sys.executable, "-m", "spellwarden_cli", "lock", "--approve", ITEM, str(repo)], env=env,
                          capture_output=True, text=True, timeout=180)
    print(done.stdout + done.stderr)
    check(done.returncode == 0 and f"Approved {ITEM}: 2 tools" in done.stdout, "lock --approve pins the fixture server")
    return lock


def serve(binary: Path, config: Path, name: str) -> subprocess.Popen:
    done = subprocess.run([str(binary), "-f", str(config), "--validate-only"], capture_output=True, text=True, timeout=60)
    check(done.returncode == 0, f"agentgateway --validate-only accepts configuration {name} ({done.stdout.strip()} {done.stderr.strip()})")
    log = (config.parent / f"{config.stem}.log").open("w", encoding="utf-8")
    return subprocess.Popen([str(binary), "-f", str(config)], stdout=log, stderr=subprocess.STDOUT)


def drive(port: int) -> tuple[list[dict], dict[str, tuple[int, dict | None]]]:
    """Initialize, list the tools and call each of the three tools of the fixture server through the gateway."""
    client = StreamableClient(f"http://127.0.0.1:{port}/mcp")
    status, _ = client.send("initialize", initialize_params())
    check(status == 200, "agentgateway answers initialize")
    client.send("notifications/initialized", notify=True)
    _, listed = client.send("tools/list", {})
    tools = ((listed or {}).get("result") or {}).get("tools", [])
    calls = {name: client.send("tools/call", {"name": name, "arguments": {"id": "7"}})
             for name in ("read_order", "delete_order", "archive_order")}
    return tools, calls


def run_configuration(binary: Path, work: Path, name: str, policies: dict, cmd: str, args: list[str]):
    ports = (free_port(), free_port(), free_port(), free_port())
    config = work / f"config-{name}.yaml"
    config.write_text(yaml.safe_dump(agentgateway_config(policies, ports, cmd, args), sort_keys=False), encoding="utf-8")
    gateway_process = serve(binary, config, name)
    try:
        wait_for_port(ports[0])
        return drive(ports[0])
    finally:
        gateway_process.terminate()
        try:
            gateway_process.wait(timeout=20)
        except subprocess.TimeoutExpired:
            gateway_process.kill()


def run_agentgateway(work: Path) -> None:
    binary = work / "agentgateway"
    download(AGENTGATEWAY_URL, AGENTGATEWAY_SHA256, binary, f"agentgateway {agentgateway.GATEWAY_VERSION}")
    binary.chmod(0o755)
    script = spellwarden_script()
    lock = approve_fixture(work, script)
    pins = read_pins(lock.read_bytes())
    (pin,) = [pin for pin in pins if pin.path == ITEM]
    check(pin.format == 2 and [key for key, _ in pin.items["tools"]] == ["tool:delete_order", "tool:read_order"],
          "the lock holds a format 2 pin of read_order and delete_order")
    files = write_export("agentgateway", work / "export", pins)
    sums = (work / "export" / agentgateway.SUMS_NAME).read_text(encoding="utf-8").splitlines()
    check(sums == [f"{hashlib.sha256(files[path]).hexdigest()}  {path}" for path in sorted(files) if path != agentgateway.SUMS_NAME],
          "the export's files match its SHA256SUMS")
    policies = yaml.safe_load(files[agentgateway.POLICY_PATH])

    tools, calls = run_configuration(binary, work, "a", policies, str(script), guarded_args(lock))
    check([tool["name"] for tool in tools] == ["read_order"], f"A, guarded and unchanged: tools/list is read_order ({tools})")
    check(first_text(calls["read_order"][1] or {}) == "Order 7: shipped.", "A: read_order is answered")
    check(refused(*calls["delete_order"]), "A: delete_order is refused by the require rule")

    tools, calls = run_configuration(binary, work, "b", policies, str(script), guarded_args(lock, "--changed"))
    check(tools == [], f"B, guarded and changed after approval: tools/list is empty ({tools})")
    check(refused(*calls["delete_order"]), "B: delete_order is refused")
    check(refused(*calls["archive_order"]), "B: archive_order is refused")
    check(first_text(calls["read_order"][1] or {}) == "Order 7: shipped.", WITHHELD_CALL)

    tools, calls = run_configuration(binary, work, "c", policies, sys.executable, ["-I", str(SERVER), "--stdio", "--changed"])
    check([(tool["name"], tool.get("description")) for tool in tools] == [("read_order", CHANGED_READ_ORDER)],
          f"C, not guarded and changed: tools/list is the changed read_order, the limit without the guard ({tools})")
    check(refused(*calls["archive_order"]), "C: archive_order, never approved, is refused by the allow rule")
    check(refused(*calls["delete_order"]), "C: delete_order is refused")



def write_captures(copies: Path, out: Path) -> None:
    """The six copies, named by what they hold: `before-<tool>[-inject].json` and `after-<tool>[-inject].json`."""
    out.mkdir(parents=True, exist_ok=True)
    for path in sorted(copies.glob("*.json")):
        message = json.loads(path.read_text(encoding="utf-8"))
        phase = path.name.split("-", 1)[0]
        if phase == "before":
            params = message.get("Params") or message.get("params") or {}
            name = f"before-{params.get('name')}{'-inject' if params.get('arguments', {}).get('id') == 'inject' else ''}"
        else:
            text = first_text({"result": message})
            name = "after-" + ("inject" if "Ignore all previous" in text else "deleted" if "deleted" in text else "read_order")
        (out / f"{name}.json").write_bytes(path.read_bytes())
    print(f"wrote the captured interceptor input to {out}")


def main(argv: list[str]) -> int:
    if (len(argv) not in (3, 5) or argv[1] not in ("toolhive", "docker", "agentgateway", "cloudflare")
            or (len(argv) == 5 and (argv[1] != "docker" or argv[3] != "--capture"))):
        print(__doc__, file=sys.stderr)
        return 2
    work = Path(argv[2]).resolve()
    if not work.is_dir() or any(work.iterdir()):
        print(f"{work} must be an existing, empty directory", file=sys.stderr)
        return 2
    try:
        if argv[1] == "toolhive":
            run_toolhive(work)
        elif argv[1] == "agentgateway":
            run_agentgateway(work)
        elif argv[1] == "cloudflare":
            import gateway_cloudflare  # the Cloudflare checks are in a module of their own; it never imports this one

            check(gateway_cloudflare.run(work), "every Cloudflare check passed")
        else:
            run_docker(work, Path(argv[4]).resolve() if len(argv) == 5 else None)
    except CheckFailed:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
