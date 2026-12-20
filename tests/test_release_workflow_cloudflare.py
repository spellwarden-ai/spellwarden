"""Engine 1.41.0: the release workflow's `gateway-exports` job runs the Cloudflare check on Node 24, with no secret, and the job
still gates the publish."""
from __future__ import annotations

from pathlib import Path

import yaml

WORKFLOW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "release.yml"
TEXT = WORKFLOW.read_text(encoding="utf-8")
JOBS = yaml.safe_load(TEXT)["jobs"]


def steps():
    return JOBS["gateway-exports"]["steps"]


def test_the_job_runs_the_cloudflare_check_after_node_24_is_installed_and_before_the_artifact_upload():
    names = [step.get("name") or step.get("uses", "") for step in steps()]
    cloudflare = next(i for i, step in enumerate(steps()) if "gateway_ci.py cloudflare" in step.get("run", ""))
    node = next(i for i, step in enumerate(steps()) if step.get("uses", "").startswith("actions/setup-node@"))
    upload = next(i for i, step in enumerate(steps()) if step.get("uses", "").startswith("actions/upload-artifact@"))
    assert node < cloudflare < upload, names
    assert steps()[node]["with"] == {"node-version": "24"}
    assert 'mkdir "$RUNNER_TEMP/cloudflare"' in steps()[cloudflare]["run"]
    assert 'tests/gateway_ci.py cloudflare "$RUNNER_TEMP/cloudflare"' in steps()[cloudflare]["run"]


def test_the_job_has_no_secret_and_no_permission_beyond_the_workflow_s_read_only_default():
    job = JOBS["gateway-exports"]
    assert "permissions" not in job and "secrets." not in yaml.safe_dump(job) and "env" not in job
    assert yaml.safe_load(TEXT)["permissions"] == {"contents": "read"}


def test_publish_still_waits_for_the_gateway_exports():
    assert "gateway-exports" in JOBS["publish"]["needs"]
