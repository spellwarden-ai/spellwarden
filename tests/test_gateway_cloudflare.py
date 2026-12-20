"""Engine 1.41.0: the pieces of the Cloudflare check of the release workflow's `gateway-exports` job that run anywhere
(`tests/gateway_cloudflare.py`): what it writes, how it reads the proxy's log and an answer, what it keeps of the environment and
what its fixture project holds. Wrangler, Docker and the Internet are used only in that job."""
from __future__ import annotations

import json
import re
from pathlib import Path

import gateway_cloudflare as gate
import pytest

ROOT = Path(__file__).resolve().parents[1]
PROJECT = ROOT / "tests" / "fixtures" / "gateways" / "cloudflare"


def test_the_project_is_written_with_the_export_of_the_test_pack_under_src_spellwarden(tmp_path):
    project = gate.write_project(tmp_path)
    folder = project / "src" / "spellwarden"
    assert sorted(path.name for path in folder.iterdir()) == ["example-sandbox.ts", "spellwarden-egress-decide.ts",
                                                              "spellwarden-egress-policy.ts", "spellwarden-egress.ts"]
    policy = (folder / "spellwarden-egress-policy.ts").read_text(encoding="ascii")
    assert '"https://demo-mcp.spellwarden.ai"' in policy and '"https://example.org:8443"' in policy
    assert '"target": "example.org:8443"' in policy and not (project / "node_modules").exists()
    assert (project / "src" / "index.ts").is_file() and (project / "package-lock.json").is_file()


def test_the_snapshot_is_the_two_servers_of_the_check():
    assert gate.SNAPSHOT.origins == ("https://demo-mcp.spellwarden.ai", "https://example.org:8443")


def test_the_log_is_read_from_the_lines_wrangler_printed():
    line = '{"spellwarden":"egress","decision":"allow","host":"pypi.org","list":"extra","method":"GET","ignored":0}'
    text = f"[wrangler:info] GET / 200\n{line}\nnoise {{\"x\":1}}\n[log] {line}\n{{\"spellwarden\":\"other\"}}\n"
    assert gate.parse_log(text) == [json.loads(line), json.loads(line)]
    assert gate.parse_log("") == []


def test_an_answer_is_refused_reached_or_silent_by_its_body_and_status():
    deny = "Spellwarden policy P 1.0 blocked a request to example.com: SW-EG-005 allows only the hosts"
    assert gate.refused(f"{deny}\n403") and not gate.refused("upstream\n403") and not gate.refused(f"{deny}\n200")
    assert gate.reached("{}\n200") and gate.reached("denied\n403") and not gate.reached(f"{deny}\n403") and not gate.reached("\n000")
    assert gate.silent("\n000") and not gate.silent("x\n200")
    for failed in ("gate request failed: timed out", "gate request failed: HTTP Error 500: Internal Server Error", "gate failed: Error: x\n", ""):
        assert not gate.reached(failed) and not gate.refused(failed) and not gate.silent(failed), failed
    assert gate.split_answer("a\nb\n418") == ("a\nb", "418")


def test_the_curl_script_prints_the_status_and_falls_back_to_000():
    script = gate.curl("https://example.com/", "-H 'Host: x'")
    assert script.startswith("curl -sS -m 20 -H 'Host: x' -w '\\n%{http_code}' 'https://example.com/'") and script.endswith("printf '\\n000'")


def test_the_environment_has_no_credentials_and_turns_metrics_off(monkeypatch):
    for name in ("CLOUDFLARE_API_TOKEN", "CLOUDFLARE_ACCOUNT_ID", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "NPM_TOKEN"):
        monkeypatch.setenv(name, "secret")
    monkeypatch.setenv("PATH", "/usr/bin")
    env = gate.environment()
    assert env["WRANGLER_SEND_METRICS"] == "false" and env["PATH"] == "/usr/bin" and set(env) <= {*gate.KEPT_ENV, "WRANGLER_SEND_METRICS", "CI", "NO_COLOR"}
    assert not any("secret" in value for value in env.values())


def test_wrangler_is_pinned_in_the_package_and_the_lock():
    package = json.loads((PROJECT / "package.json").read_text(encoding="utf-8"))
    lock = json.loads((PROJECT / "package-lock.json").read_text(encoding="utf-8"))
    assert package["devDependencies"] == {"wrangler": gate.WRANGLER} == lock["packages"][""]["devDependencies"]
    assert lock["packages"]["node_modules/wrangler"]["version"] == gate.WRANGLER and package["name"] == lock["name"] == lock["packages"][""]["name"]


def test_the_wrangler_configuration_names_each_class_once_in_containers_bindings_and_exports():
    config = json.loads((PROJECT / "wrangler.json").read_text(encoding="utf-8"))
    names = ["Sandbox", "Open", "Precedence"]
    assert [item["class_name"] for item in config["containers"]] == names
    assert [item["class_name"] for item in config["durable_objects"]["bindings"]] == names and sorted(config["exports"]) == sorted(names)
    assert all(item["scheduling_policy"] == "durable_object" and item["images"]["base"]["dockerfile"] == "./container/Dockerfile"
               for item in config["containers"])
    assert config["compatibility_date"] >= "2025-11-17"


def test_the_container_trusts_cloudflares_authority_and_has_the_tools_the_check_uses():
    dockerfile = (PROJECT / "container" / "Dockerfile").read_text(encoding="utf-8")
    assert all(word in dockerfile for word in ("ca-certificates", "curl", "netcat-openbsd")) and 'ENTRYPOINT ["sh", "/start.sh"]' in dockerfile
    start = (PROJECT / "container" / "start.sh").read_text(encoding="utf-8")
    assert "/etc/cloudflare/certs/cloudflare-containers-ca.crt" in start and "update-ca-certificates" in start and "touch /tmp/ready" in start


def test_the_worker_registers_nothing_but_through_the_export_and_the_one_intercept_the_precedence_check_adds():
    source = (PROJECT / "src" / "index.ts").read_text(encoding="utf-8")
    assert source.count("interceptOutbound") == 1 and 'interceptOutboundHttps("example.com", ' in source
    assert source.count("registerSpellwardenEgress(container") == 2 and "enableInternet: true" in source
    assert source.index('interceptOutboundHttps("example.com"') < source.index("registerSpellwardenEgress(container", source.index("class Precedence"))


@pytest.mark.parametrize("bad", [[], ["a", "b"]])
def test_main_refuses_the_wrong_number_of_arguments(bad, capsys):
    assert gate.main(bad) == 2 and "Cloudflare" in capsys.readouterr().err


def test_main_refuses_a_directory_that_is_not_empty(tmp_path):
    (tmp_path / "left").write_text("x", encoding="utf-8")
    assert gate.main([str(tmp_path)]) == 2 and gate.main([str(tmp_path / "missing")]) == 2


def test_the_module_never_imports_the_check_it_is_called_from():
    assert not re.search(r"^\s*(import|from) gateway_ci", (ROOT / "tests" / "gateway_cloudflare.py").read_text(encoding="utf-8"), re.MULTILINE)


class _Gate:
    """A local stand-in for the gate Worker: it answers each POST with the next of `answers`, then repeats the last."""

    def __init__(self, answers):
        import http.server
        import threading

        outer = self
        self.answers, self.requests = list(answers), 0

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                body = outer.answers[min(outer.requests, len(outer.answers) - 1)].encode("utf-8")
                outer.requests += 1
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def fake_gate():
    gates = []

    def make(*answers):
        gates.append(_Gate(answers))
        return gates[-1]

    yield make
    for gate_server in gates:
        gate_server.close()


def test_a_step_that_failed_inside_the_container_is_tried_again_until_it_holds(fake_gate):
    server = fake_gate("\n000", "ok\n200")
    answer = gate.run_in(server.port, "sandbox", gate.curl("https://pypi.org/simple/pip/"), 3, gate.reached)
    assert gate.reached(answer) and server.requests == 2


def test_a_step_that_never_holds_is_tried_as_often_as_allowed_and_returns_its_last_answer(fake_gate):
    server = fake_gate("\n000")
    answer = gate.run_in(server.port, "sandbox", gate.curl("https://pypi.org/simple/pip/"), 3, gate.reached)
    assert not gate.reached(answer) and server.requests == 3


def test_a_step_that_holds_at_once_is_run_once_and_a_step_without_a_condition_keeps_its_old_behaviour(fake_gate):
    server = fake_gate("ok\n200")
    assert gate.reached(gate.run_in(server.port, "sandbox", "x", 3, gate.reached)) and server.requests == 1
    server = fake_gate("\n000")
    assert gate.run_in(server.port, "sandbox", "x", 3) == "\n000" and server.requests == 1


def test_an_error_of_the_gate_itself_is_still_tried_again(fake_gate):
    server = fake_gate("gate failed: Error: x", "SSH-2.0-OpenSSH_9")
    answer = gate.run_in(server.port, "open", "x", 3, lambda text: text.strip().startswith("SSH-"))
    assert answer.startswith("SSH-") and server.requests == 2


def _line(host, decision="deny", listed="none"):
    return {"spellwarden": "egress", "decision": decision, "host": host, "list": listed, "method": "GET", "ignored": 0}


def test_a_request_is_decided_only_by_lines_of_its_host_with_the_decision_and_the_list():
    allow = _line("demo-mcp.spellwarden.ai", "allow", "registry")
    assert gate.decided([allow], "demo-mcp.spellwarden.ai", "allow", "registry") and gate.decided([_line("example.com")], "example.com", "deny")
    assert not gate.decided([], "example.com", "deny") and not gate.decided(None, "example.com", "deny")
    assert not gate.decided([allow, _line("example.com", "allow", "registry")], "demo-mcp.spellwarden.ai", "allow", "registry")
    assert not gate.decided([_line("demo-mcp.spellwarden.ai", "allow", "extra")], "demo-mcp.spellwarden.ai", "allow", "registry")
    assert not gate.decided([_line("example.com"), _line("example.com", "allow", "registry")], "example.com", "deny")


def test_the_log_is_read_again_until_the_line_is_there_or_the_time_is_out():
    reads = [[], [], [_line("a")]]
    calls = []

    def read():
        calls.append(1)
        return reads[min(len(calls) - 1, len(reads) - 1)]

    assert gate.wait_for_lines(read, bool, 5.0, 0.0) == [_line("a")] and len(calls) == 3
    calls.clear()
    assert gate.wait_for_lines(lambda: [], bool, 0.05, 0.01) == []


class _Log:
    """A log that shows each line only `lag` reads after the request that caused it."""

    def __init__(self, lag: int):
        self.lag, self.reads, self.entries = lag, 0, []

    def send(self, host, **more):
        self.entries.append((self.reads + self.lag, _line(host, **more)))

    def read(self):
        self.reads += 1
        return [line for due, line in self.entries if due < self.reads]


@pytest.mark.parametrize("lag", [0, 1, 4])
def test_a_window_holds_what_was_logged_between_its_two_sentinels_however_late_a_line_is(lag):
    log = _Log(lag)
    window = gate.Window(log.send, log.read, 5.0, 0.0)
    log.send("example.com")  # its line may come after the window is asked for
    window.open()
    assert window.lines() == []
    log.send("pypi.org", decision="allow", listed="extra")
    assert window.lines() == [_line("pypi.org", "allow", "extra")] and window.lines() == []


def test_a_window_whose_sentinel_is_never_logged_gives_none_and_never_an_empty_list():
    window = gate.Window(lambda _host: None, lambda: [_line("x")], 0.02, 0.005)
    window.open()
    assert window.lines() is None
    log = _Log(0)
    window = gate.Window(log.send, log.read, 0.02, 0.005)
    window.open()
    window.send = lambda _host: None
    assert window.lines() is None and window.lines() is None
