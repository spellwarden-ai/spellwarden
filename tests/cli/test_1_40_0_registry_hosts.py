"""Engine 1.40.0: a server at an IPv6 address the registry does not admit gives SW-REG-002 as any other server does, and one at a
bracketed host that is no plain address (it has no identity) gives SW-REG-003. Both are high."""
from __future__ import annotations

import pytest
from conftest import scan_json
from test_connected_gate import DASH, base_repo, check_answer, env_of, mcp, regs, serve

TEMPLATE = f"{DASH}/mcp-servers?add=1&url="


def test_an_ipv6_server_that_is_not_admitted_gives_sw_reg_002(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo = base_repo(make_repo, tmp_path, {".mcp.json": mcp({"v6": {"url": "https://[2001:DB8:0:0::1]:8443/mcp"}})})
    serve(fake, check_answer(skills=[None, None], servers=[TEMPLATE], stdio=[], plugins=[None], marketplaces=[None]))
    code, report, _, err = scan_json(run_cli, repo, env_of())
    assert code == 1, err
    (finding,) = regs(report)
    assert (finding["rule_id"], finding["severity"]) == ("SW-REG-002", "high")


@pytest.mark.parametrize("url", ["https://[abc:]/mcp", "https://[::1%25eth0]/mcp", "https://[fe80::1%eth0]/mcp"])
def test_a_bracketed_host_that_is_no_plain_address_gives_sw_reg_003(url, make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    repo = base_repo(make_repo, tmp_path, {".mcp.json": mcp({"odd": {"url": url}})})
    serve(fake, check_answer(skills=[None, None], servers=[], stdio=[], plugins=[None], marketplaces=[None]))
    code, report, _, err = scan_json(run_cli, repo, env_of())
    assert code == 1, err
    assert [(f["rule_id"], f["severity"]) for f in regs(report)] == [("SW-REG-003", "high")]
