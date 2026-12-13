"""The shared upload vectors of engine 1.34.0 (spec 12.3, "upload contract, scanner 1.34.0 revision"): six bodies the scanner sends and
what a server of the revision answers for each. `tests/fixtures/ci/upload-vectors/` is byte-equal in `spellwarden-oss` and in the
hosted repository (`backend/tests/fixtures/ci/upload-vectors/`); the hosted tests assert `server`, this repository's assert `body`
(`tests/cli/test_1_34_0_upload_contract.py`). Every value is fictitious. Run `python tests/ci_upload_vectors.py` to rewrite the files
after a change to the contract; the test compares them byte for byte, so a change is always a visible one."""
from __future__ import annotations

import copy
import json
from pathlib import Path

from org_pins_support import ITEM, launch_identity, pin_item

DIRECTORY = Path(__file__).resolve().parent / "fixtures" / "ci" / "upload-vectors"
LIMITS = {"upload_max_bytes": 1048576, "upload_max_findings": 500, "upload_max_items": 2000, "upload_max_probes": 200}
PIN = pin_item()  # a pin `parse_pin` accepts, so the body is one a scanner can send
RUN = {"provider": "github", "repository": {"identity": "github:github.com/acme/tools", "url": "https://github.com/acme/tools",
                                            "visibility": "private", "scope": ""},
       "kind": "default_branch", "event": "push", "request_number": None, "head_sha": None, "head_ref": None,
       "sha": "1" * 40, "ref_name": "main", "default_branch": "main", "run_url": "https://github.com/acme/tools/actions/runs/9",
       "idempotency_key": "https://github.com/acme/tools/actions/runs/9#scan#1"}
SKILL_FINDING = {"rule_id": "SW-SKL-007", "severity": "high", "title": "Remote script piped to a shell",
                 "location": {"path": "skills/deploy/run.sh", "line": 2}, "evidence": "curl | sh", "fingerprint": "2" * 64,
                 "malicious_indicator": False, "item": "skills/deploy", "suppressed": False, "baseline": None}
DEPENDENCY_FINDING = {"rule_id": "SW-DEP-001", "severity": "high", "title": "Dependency with a known vulnerability",
                      "location": {"path": "package-lock.json", "line": 7}, "malicious_indicator": False,
                      "evidence": "sw-fixture-left 1.2.0 (npm): GHSA-sw00-test-0001 Fictitious flaw; fixed in 1.2.1",
                      "fingerprint": "3" * 64, "item": "package-lock.json", "suppressed": False, "baseline": None,
                      "advisory": {"id": "GHSA-sw00-test-0001", "aliases": ["CVE-2099-0001"],
                                   "url": "https://osv.dev/vulnerability/GHSA-sw00-test-0001", "summary": "Fictitious flaw",
                                   "ecosystem": "npm", "package": "sw-fixture-left", "version": "1.2.0", "fixed": "1.2.1",
                                   "severity_source": "database", "cvss_vector": None, "modified": "2099-01-01T00:00:00Z",
                                   "lookup": "offline"}}
BLOCK = {"lookup": "offline", "database": {"npm": "2026-12-13T21:00:00Z"}, "files": 1, "packages": 1, "checked": 1,
         "not_checked": 0, "complete": True}
CONNECTED = {"credential": "oidc", "org": {"slug": "acme", "name": "Acme"}, "run": {}, "policy": {}, "registry": None,
             "upload": None}


def report(*, findings: list, dependencies: dict | None, notices: list) -> dict:
    document = {"schema": 1, "scanner_version": "1.34.0", "rules_version": "2026.12.7", "as_of": "2026-12-14", "items": [],
                "findings": findings, "probes": [], "lock": {"status": "ok", "added": [], "removed": [], "changed": []},
                "notices": notices, "errors": [], "fail_on": "high", "exit_code": 1, "connected": copy.deepcopy(CONNECTED)}
    if dependencies is not None:
        document["dependencies"] = dependencies
    return document


def vectors() -> dict[str, dict]:
    """`{file name: vector}` built with `connected.reduce_report`, so a change to the reduction is a change of the files."""
    from spellwarden_cli import connected

    path_notice = {"code": "file_too_large", "path": "docs/big.md", "message": "docs/big.md is over the limit"}
    both = [SKILL_FINDING, DEPENDENCY_FINDING]
    with_env = launch_identity() + " args=30e5d80a3d7f00845d4fbe621e8dec27"  # the launch with the names of its `env`, as the lock sees it
    pins = ([{"item": ITEM, "command_identity": with_env, "launch_identity": launch_identity(), "pin": PIN}], 1)
    held_back = {"code": "dependency_findings_not_uploaded", "path": "",
                 "message": "1 known-vulnerability finding (SW-DEP) is in this report and was not uploaded: the service does not "
                            "accept them yet"}

    def vector(name, document, *, server, **options):
        body_report, _dropped, _cut = connected.reduce_report(document, LIMITS, envelope={"schema": 1, "run": RUN}, **options)
        return f"{name}.json", {"name": name, "server": server, "body": {"schema": 1, "run": RUN, "report": body_report}}

    # `lock_pins` kept 200 of 201 entries; two stand for them here, the file stays small
    cut_pins = ([{"item": f".mcp.json#s{n:03d}", "command_identity": with_env, "launch_identity": launch_identity(),
                  "pin": {**PIN, "path": f".mcp.json#s{n:03d}"}} for n in range(2)], 201)
    stored = {"accepted": True, "sw_dep": "stored", "pins": "replace", "notice": None}
    built = [
        vector("1.33.0-body", report(findings=[SKILL_FINDING], dependencies=None, notices=[]),
               server={"accepted": True, "sw_dep": "none", "pins": "keep", "notice": None}),
        vector("1.34.0-paths-sw-dep-and-pins", report(findings=both, dependencies=BLOCK, notices=[path_notice]),
               server=stored, dependency_findings=True, pins=pins),
        vector("1.34.0-dependency-findings-false", report(findings=both, dependencies=BLOCK, notices=[path_notice, held_back]),
               server={"accepted": True, "sw_dep": "none", "pins": "replace", "notice": None}, pins=pins),
        vector("1.34.0-lock-unread", report(findings=both, dependencies=BLOCK, notices=[path_notice]),
               server={"accepted": True, "sw_dep": "stored", "pins": "keep",
                       "notice": {"code": "pin_not_stored", "reason": "lock_unread"}}, dependency_findings=True, pins=None),
        vector("1.34.0-pins-cut", report(findings=both, dependencies=BLOCK, notices=[path_notice]),
               server={"accepted": True, "sw_dep": "stored", "pins": "keep",
                       "notice": {"code": "pin_not_stored", "reason": "truncated"}}, dependency_findings=True, pins=cut_pins),
        vector("1.34.0-server-without-the-capability", report(findings=[SKILL_FINDING], dependencies=None, notices=[path_notice]),
               server={"accepted": True, "sw_dep": "none", "pins": "keep", "notice": None, "answered_by": "a server before 1.34.0"}),
    ]
    return dict(built)


def text(vector: dict) -> str:
    return json.dumps(vector, indent=1, sort_keys=True) + "\n"


if __name__ == "__main__":
    DIRECTORY.mkdir(parents=True, exist_ok=True)
    for name, vector in vectors().items():
        (DIRECTORY / name).write_text(text(vector), encoding="utf-8")
        print(DIRECTORY / name)
