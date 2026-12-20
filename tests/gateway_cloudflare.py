"""The Cloudflare step of the release workflow's `gateway-exports` job (engine 1.41.0): the Cloudflare sandbox egress export of a
test pack, run by Cloudflare's own local runtime (`wrangler dev`, pinned) in front of a container, and what the container can and
cannot reach. Linux with Docker and Node 24; never run by pytest. `tests/gateway_ci.py cloudflare DIR` calls `run`.

The project is `tests/fixtures/gateways/cloudflare/` (three Durable Objects, each with one container). The export is written into
its `src/spellwarden/`, `npm ci` installs the Wrangler of `package-lock.json`, and `wrangler dev` runs with metrics off and no
credentials in its environment. The checks, each with a limit on its wait:

1. a registry host over HTTPS reaches its server, the same host over HTTP gets 403, an extra host reaches its server, an
   unlisted host gets 403 over both schemes, the port target is seen by the proxy and logged `allow` from the registry list, an
   unlisted port and a bare IP address get no HTTP answer;
2. an SSH greeting sent to github.com port 22, by name and by address, gets no byte back;
3. the runtime gives the proxy the host of the Host header, and both the decision and the request that leaves follow it: an unlisted
   host with the Host header of a registry host is logged allow for the registry host and reaches only that one, and a registry host
   with the Host header of an unlisted one is refused and logged deny for the unlisted one;
4. the log holds one line per request with the decision, the host, the list and the method, and no path;
5. the same container started with the Internet on gets the SSH banner and an answer from a bare IP address, and the proxy logs
   nothing for it (read up to a sentinel request that is logged after them): the control that gives the silence of check 2 its
   meaning;
6. a UDP time request with the Internet off is printed and never asserted;
7. a host name resolves to a placeholder address inside the container, and the request to it is still refused;
8. an intercept registered for example.com before the proxy lets that host pass without a line in the proxy's log.

Exit 0 when every check passes. Steps that reach the Internet are tried three times."""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path

from spellwarden_scan import baseline_pack, build_export
from spellwarden_scan.exports.cloudflare import EgressSnapshot, egress_origin

ROOT = Path(__file__).resolve().parents[1]
PROJECT = ROOT / "tests" / "fixtures" / "gateways" / "cloudflare"
BUILT = "2026-12-20T10:00:00Z"
WRANGLER = "4.176.0"
URLS = ("https://demo-mcp.spellwarden.ai/search/mcp", "https://example.org:8443/mcp")
SNAPSHOT = EgressSnapshot(tuple(sorted(egress_origin(url) for url in URLS)), 1, BUILT)
START_SECONDS = 300.0
STEP_SECONDS = 150
LOG_WAIT_SECONDS = 30.0
TRIES = 3
LOG_LINE = re.compile(r'\{"spellwarden":"egress"[^{}]*\}')
LOG_KEYS = {"spellwarden", "decision", "host", "list", "method", "ignored"}
DENY = "Spellwarden policy"
KEPT_ENV = ("PATH", "HOME", "LANG", "TMPDIR", "DOCKER_HOST", "XDG_RUNTIME_DIR")


def say(ok: bool, what: str) -> bool:
    print(("ok: " if ok else "FAILED: ") + what)
    return ok


def parse_log(text: str) -> list[dict]:
    """The proxy's log lines in the text Wrangler printed, in order."""
    return [json.loads(line) for line in LOG_LINE.findall(text)]


def curl(url: str, *options: str) -> str:
    """A script that prints the body, a line feed and the HTTP status of one request (`000` when nothing answered)."""
    return f"curl -sS -m 20 {' '.join(options)} -w '\\n%{{http_code}}' '{url}' 2>/dev/null || printf '\\n000'"


def split_answer(text: str) -> tuple[str, str]:
    """`(body, status)` of what `curl` printed."""
    body, _, status = text.rpartition("\n")
    return body, status.strip()


def refused(text: str) -> bool:
    body, status = split_answer(text)
    return status == "403" and body.startswith(DENY)


def reached(text: str) -> bool:
    """An HTTP answer that is not the proxy's own: a status of three digits, so the text of a failed gate request is none."""
    body, status = split_answer(text)
    return re.fullmatch("[1-5][0-9]{2}", status) is not None and not body.startswith(DENY)


def silent(text: str) -> bool:
    """No HTTP answer at all."""
    return split_answer(text)[1] == "000"


GREETING = "(printf 'SSH-2.0-gate\\r\\n'; sleep 4) | timeout 9 nc {target} 22 | head -c 24 | tr -cd '[:print:]'"
UDP_TIME = "printf '\\043%047d' 0 | timeout 6 nc -u -w 3 162.159.200.1 123 | od -An -tx1 | head -2"


def environment() -> dict[str, str]:
    env = {name: os.environ[name] for name in KEPT_ENV if name in os.environ}
    env.update({"WRANGLER_SEND_METRICS": "false", "CI": "true", "NO_COLOR": "1"})
    return env


def write_project(work: Path) -> Path:
    """The gate project in `work`, with the export of the test pack under `src/spellwarden/`."""
    project = work / "project"
    shutil.copytree(PROJECT, project, ignore=shutil.ignore_patterns("node_modules", ".wrangler"))
    files = build_export(baseline_pack(), "cloudflare-egress", built_at=BUILT, egress=SNAPSHOT)
    folder = project / "src" / "spellwarden"
    folder.mkdir(parents=True)
    for path, content in files.items():
        if path.startswith("cloudflare/"):
            (folder / path.split("/", 1)[1]).write_bytes(content)
    return project


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def docker_ids(kind: str) -> set[str]:
    done = subprocess.run(["docker", kind, "-aq"] if kind == "ps" else ["docker", "images", "-q"], capture_output=True, text=True,
                          encoding="utf-8", check=False)
    return set(done.stdout.split())


def start_wrangler(project: Path, port: int, log: Path) -> subprocess.Popen:
    with log.open("wb") as handle:
        return subprocess.Popen(["npx", "--no-install", "wrangler", "dev", "--config", "wrangler.json", "--ip", "127.0.0.1", "--port",
                                 str(port)], cwd=project, env=environment(), stdout=handle, stderr=subprocess.STDOUT, start_new_session=True)


def wait_until_ready(port: int, process: subprocess.Popen) -> bool:
    deadline = time.monotonic() + START_SECONDS
    while time.monotonic() < deadline and process.poll() is None:
        with socket.socket() as probe:
            if probe.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(1)
    return False


def run_in(port: int, name: str, script: str, tries: int = 1, until: Callable[[str], bool] | None = None) -> str:
    """The output of `script` run inside the container of `name`. A try counts when the gate answered and, with `until`, when
    `until(answer)` holds: the script is run again otherwise, up to `tries` times, and the last output is returned."""
    answer = ""
    for _ in range(tries):
        request = urllib.request.Request(f"http://127.0.0.1:{port}/run/{name}", data=script.encode("utf-8"), method="POST")
        try:
            with urllib.request.urlopen(request, timeout=STEP_SECONDS) as response:
                answer = response.read().decode("utf-8", "replace")
        except (urllib.error.URLError, OSError, TimeoutError) as error:
            answer = f"gate request failed: {error}"
            continue
        if not answer.startswith("gate failed:") and (until is None or until(answer)):
            return answer
    return answer


def stop(process: subprocess.Popen) -> None:
    if process.poll() is None:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)


def log_of(log: Path) -> list[dict]:
    return parse_log(log.read_text(encoding="utf-8", errors="replace"))


def wait_for_lines(read: Callable[[], list[dict]], ready: Callable[[list[dict]], bool], seconds: float = LOG_WAIT_SECONDS,
                   pause: float = 0.5) -> list[dict]:
    """The log as `read` returns it once `ready(lines)` holds, or after `seconds` when it never does (Wrangler writes a line a
    moment after the request that caused it)."""
    deadline = time.monotonic() + seconds
    lines = read()
    while not ready(lines) and time.monotonic() < deadline:
        time.sleep(pause)
        lines = read()
    return lines


def decided(lines: list[dict] | None, host: str, decision: str, listed: str | None = None) -> bool:
    """`lines`, what one request caused, hold a line for `host` and every line is for it, with `decision` (and, when given, the list
    `listed`). No line at all is a failure: the request may never have reached the proxy."""
    return bool(lines) and all(line.get("host") == host and line.get("decision") == decision
                               and (listed is None or line.get("list") == listed) for line in lines)


def sentinel_index(lines: list[dict], since: int, sentinel: str) -> int | None:
    """The place of the first line for `sentinel` after the first `since` lines; None when it is not logged yet."""
    return next((number for number, line in enumerate(lines[since:], start=since) if line.get("host") == sentinel), None)


class Window:
    """What the proxy logged between two points. Wrangler writes a line a moment after the request that caused it, so both points are
    a sentinel: a refused request of a name used for nothing else, sent from the sandbox and waited for in the log. A line of an
    earlier request that comes late stands before the first sentinel, and one of a later request cannot be missed. `send(host)`
    requests a host, `read()` gives the log."""

    def __init__(self, send: Callable[[str], object], read: Callable[[], list[dict]], seconds: float = LOG_WAIT_SECONDS, pause: float = 0.5):
        self.send, self.read, self.seconds, self.pause = send, read, seconds, pause
        self.counter = 0
        self.start: int | None = None

    def _sentinel(self, since: int) -> tuple[list[dict], int | None]:
        self.counter += 1
        name = f"sentinel-{self.counter}.example.net"
        self.send(name)
        lines = wait_for_lines(self.read, lambda found: sentinel_index(found, since, name) is not None, self.seconds, self.pause)
        return lines, sentinel_index(lines, since, name)

    def open(self) -> None:
        _lines, place = self._sentinel(0)
        self.start = None if place is None else place + 1

    def lines(self) -> list[dict] | None:
        """The lines since `open`, or since the last call; None when a sentinel was never logged."""
        if self.start is None:
            return None
        since = self.start
        found, place = self._sentinel(since)
        self.start = None if place is None else place + 1
        return None if place is None else found[since:place]


def run(work: Path) -> bool:
    """Run every check; True when all passed. Containers and images the run created are removed at the end."""
    results: list[bool] = []

    def check(ok: bool, what: str) -> None:
        results.append(say(ok, what))

    project = write_project(work)
    containers, images = docker_ids("ps"), docker_ids("images")
    installed = subprocess.run(["npm", "ci", "--no-audit", "--no-fund"], cwd=project, env={**environment(), "PATH": os.environ["PATH"]},
                               capture_output=True, text=True, encoding="utf-8", check=False)
    check(installed.returncode == 0, "npm ci installs the pinned Wrangler " + WRANGLER)
    if installed.returncode != 0:
        print(installed.stdout[-2000:] + installed.stderr[-2000:])
        return False
    port, log = free_port(), work / "wrangler.log"
    process = start_wrangler(project, port, log)
    try:
        if not wait_until_ready(port, process):
            check(False, f"wrangler dev listens on port {port} within {START_SECONDS:.0f} s")
            print(log.read_text(encoding="utf-8", errors="replace")[-4000:])
            return False
        sandbox = lambda script, tries=TRIES, until=None: run_in(port, "sandbox", script, tries, until)  # noqa: E731
        check(reached(sandbox(curl("https://demo-mcp.spellwarden.ai/search/mcp"), until=reached)), "a registry host over HTTPS reaches its server")
        check(refused(sandbox(curl("http://demo-mcp.spellwarden.ai/search/mcp"))), "the same host over HTTP gets 403 with the deny body")
        check(reached(sandbox(curl("https://pypi.org/simple/pip/"), until=reached)), "an extra host reaches its server")
        check(refused(sandbox(curl("https://example.com/"))), "an unlisted host over HTTPS gets 403 with the deny body")
        check(refused(sandbox(curl("http://example.com/"))), "an unlisted host over HTTP gets 403 with the deny body")
        window = Window(lambda host: sandbox(curl(f"https://{host}/"), 1), lambda: log_of(log))
        window.open()
        sandbox(curl("https://example.org:8443/"), 1)
        check(decided(window.lines(), "example.org", "allow", "registry"),
              "the port target is seen by the proxy, ahead of the broad intercept, and logged allow from the registry list")
        check(silent(sandbox(curl("https://example.com:8443/"), 1)), "an unlisted port gets no HTTP answer")
        check(silent(sandbox(curl("https://1.1.1.1/"), 1)), "a bare IP address over HTTPS fails")
        for target in ("github.com", "140.82.121.3"):
            greeting = sandbox(GREETING.format(target=target), 1).strip()
            check(greeting == "", f"an SSH greeting to {target} port 22 gets no byte back")
        window.open()
        forged = sandbox(curl("https://example.com/", "-H 'Host: demo-mcp.spellwarden.ai'"), 1)
        check(not refused(forged) and decided(window.lines(), "demo-mcp.spellwarden.ai", "allow", "registry"),
              "a request for an unlisted host with the Host header of a registry host is decided, and logged, as the registry host alone")
        forged = sandbox(curl("https://demo-mcp.spellwarden.ai/search/mcp", "-H 'Host: example.com'"), 1)
        check(refused(forged) and decided(window.lines(), "example.com", "deny"),
              "a request for a registry host with the Host header of an unlisted host is refused and logged deny")
        lines = log_of(log)
        check(bool(lines) and all(set(line) == LOG_KEYS and line["decision"] in ("allow", "deny") for line in lines),
              "every log line holds the decision, the host, the list and the method, and nothing else")
        check(not any("/" in str(value) for line in lines for value in line.values()), "no log line holds a path")
        print("udp time request with the Internet off (printed, never asserted): " + sandbox(UDP_TIME, 1).strip().replace("\n", " | "))
        name = sandbox("getent ahostsv4 example.com | head -1", 1).strip()
        check(name != "", "a host name resolves inside the container (to a placeholder address): " + name)
        check(refused(sandbox(curl("https://example.com/"), 1)), "the request to a name that resolves is still refused")
        window.open()
        banner = run_in(port, "open", GREETING.format(target="github.com"), TRIES, lambda text: text.strip().startswith("SSH-")).strip()
        check(banner.startswith("SSH-"), "with the Internet on, the SSH greeting to github.com gets its banner back: " + banner[:30])
        check(reached(run_in(port, "open", curl("https://1.1.1.1/"), TRIES, reached)), "with the Internet on, a bare IP address answers")
        check(window.lines() == [], "the proxy logs nothing for what the Internet-on container reached directly")
        passed = run_in(port, "precedence", curl("https://example.com/"), TRIES, reached)
        check(reached(passed), "an intercept registered for example.com before the proxy lets the host pass")
        check(window.lines() == [], "the proxy's log has no line for the host that bypassed it")
    finally:
        stop(process)
        for container in docker_ids("ps") - containers:
            subprocess.run(["docker", "rm", "-f", container], capture_output=True, check=False)
        for image in docker_ids("images") - images:
            subprocess.run(["docker", "rmi", "-f", image], capture_output=True, check=False)
    return all(results)


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    work = Path(argv[0]).resolve()
    if not work.is_dir() or any(work.iterdir()):
        print(f"{work} must be an existing, empty directory", file=sys.stderr)
        return 2
    return 0 if run(work) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
