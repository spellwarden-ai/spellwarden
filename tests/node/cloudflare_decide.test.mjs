// The decision module of the Cloudflare sandbox egress export (engine 1.41.0), run by Node with no Cloudflare runtime: `decide`,
// `registrations`, `ignoredCount` and `respond`, the handler's logic with its parts passed in. `tests/cloudflare_ci.py write`
// puts the files under SPELLWARDEN_CLOUDFLARE_DIR.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { test } from "node:test";

const DIR = process.env.SPELLWARDEN_CLOUDFLARE_DIR;
if (!DIR) throw new Error("SPELLWARDEN_CLOUDFLARE_DIR is not set: run `make check-node`, or `uv run --locked python tests/cloudflare_ci.py write DIR` and set it");
const load = async (folder, name) => import(pathToFileURL(join(DIR, folder, name)).href);
const decideModule = await load("registry", "spellwarden-egress-decide.ts");
const { POLICY } = await load("registry", "spellwarden-egress-policy.ts");
const { POLICY: EMPTY } = await load("empty", "spellwarden-egress-policy.ts");
const { decide, registrations, respond, refusal, ignoredCount } = decideModule;

test("the registry policy holds the origins and the routes of the fixture", () => {
  assert.equal(POLICY.registry_version, 7);
  assert.deepEqual(POLICY.origins, [
    "http://10.0.0.7:8080", "http://nonstandard.example.net:8081", "http://plain.example.net", "https://10.0.0.8",
    "https://mcp.example.com", "https://tools.example.org:8443",
  ]);
  assert.deepEqual(POLICY.port_targets.map((p) => p.target), ["10.0.0.7:8080", "tools.example.org:8443"]);
  assert.deepEqual(POLICY.unroutable.map((u) => u.reason), ["plain HTTP on a port other than 80", "HTTPS to an IP address"]);
  assert.equal(EMPTY.registry_version, null);
  assert.deepEqual(EMPTY.origins, []);
});

test("an address of the registry is allowed, with its scheme, host and port equal", () => {
  assert.deepEqual(decide("https://mcp.example.com/mcp?x=1", POLICY, []), { allow: true, list: "registry", host: "mcp.example.com" });
  assert.deepEqual(decide("https://MCP.example.com:443/", POLICY, []), { allow: true, list: "registry", host: "mcp.example.com" });
  assert.equal(decide("https://mcp.example.com./x", POLICY, []).allow, true);
  assert.equal(decide("https://tools.example.org:8443/x", POLICY, []).allow, true);
  assert.equal(decide("http://plain.example.net/x", POLICY, []).allow, true);
  assert.equal(decide("http://10.0.0.7:8080/x", POLICY, []).allow, true);
});

test("a request that is not to an admitted origin is refused", () => {
  for (const url of [
    "http://mcp.example.com/mcp", "https://mcp.example.com:8443/mcp", "https://tools.example.org/mcp", "https://tools.example.org:9443/",
    "https://other.example.com/", "https://evilmcp.example.com/", "https://mcp.example.com.evil.example/", "https://sub.mcp.example.com/",
    "ftp://mcp.example.com/", "wss://mcp.example.com/", "not a url", "", "https://", "http://10.0.0.7/",
  ]) {
    assert.equal(decide(url, POLICY, []).allow, false, url);
  }
});

test("an extra host is allowed on its default port only, by name, by pattern (not the apex) or as an IPv4 address", () => {
  const extra = ["pypi.org", "*.pythonhosted.org", "192.0.2.5"];
  assert.deepEqual(decide("https://pypi.org/simple", EMPTY, extra), { allow: true, list: "extra", host: "pypi.org" });
  assert.equal(decide("http://pypi.org/simple", EMPTY, extra).allow, true);
  assert.equal(decide("https://pypi.org:8443/simple", EMPTY, extra).allow, false);
  assert.equal(decide("https://files.pythonhosted.org/x", EMPTY, extra).allow, true);
  assert.equal(decide("https://a.b.pythonhosted.org/x", EMPTY, extra).allow, true);
  assert.equal(decide("https://pythonhosted.org/x", EMPTY, extra).allow, false);
  assert.equal(decide("https://192.0.2.5/x", EMPTY, extra).allow, true);
  assert.equal(decide("https://192.0.2.6/x", EMPTY, extra).allow, false);
  assert.equal(decide("https://evilpypi.org/x", EMPTY, extra).allow, false);
});

test("an entry of extraHosts that is not a plain host name, pattern or IPv4 address is ignored and counted", () => {
  const bad = ["*", "*.", "https://pypi.org", "pypi.org:443", "pypi.org/x", " pypi.org", "PyPI.org", "", "a b", 7, null, { host: "x" }, "[::1]", "a..b"];
  assert.equal(ignoredCount(bad), bad.length);
  assert.equal(ignoredCount(["pypi.org", "*.example.com", "10.1.2.3"]), 0);
  assert.equal(ignoredCount(undefined), 0);
  assert.equal(ignoredCount("pypi.org"), 0);
  for (const url of ["https://pypi.org/", "https://anything.example/", "https://a.b/"]) {
    assert.equal(decide(url, EMPTY, bad).allow, false, url);
  }
});

test("registrations: each port target first, then every HTTPS request, then every HTTP request", () => {
  assert.deepEqual(registrations(POLICY), [
    { method: "interceptOutboundHttp", target: "10.0.0.7:8080" },
    { method: "interceptOutboundHttps", target: "tools.example.org:8443" },
    { method: "interceptOutboundHttps", target: "*" },
    { method: "interceptAllOutboundHttp", target: null },
  ]);
  assert.deepEqual(registrations(EMPTY), [
    { method: "interceptOutboundHttps", target: "*" },
    { method: "interceptAllOutboundHttp", target: null },
  ]);
});

function deps(over = {}) {
  const forwarded = [];
  const logs = [];
  return {
    forwarded, logs,
    policy: POLICY, extraHosts: () => ["pypi.org"], decide,
    forward: async (request) => { forwarded.push(request.url); return new Response("upstream", { status: 200 }); },
    log: (line) => logs.push(line),
    ...over,
  };
}

test("respond forwards an allowed request and logs one line with no path, query, header or body", async () => {
  const d = deps();
  const answer = await respond(new Request("https://mcp.example.com/mcp?token=secret", { method: "POST", body: "payload", headers: { authorization: "Bearer x" } }), d);
  assert.equal(answer.status, 200);
  assert.deepEqual(d.forwarded, ["https://mcp.example.com/mcp?token=secret"]);
  assert.equal(d.logs.length, 1);
  assert.deepEqual(JSON.parse(d.logs[0]), { spellwarden: "egress", decision: "allow", host: "mcp.example.com", list: "registry", method: "POST", ignored: 0 });
  for (const secret of ["secret", "payload", "Bearer", "/mcp"]) assert.ok(!d.logs[0].includes(secret), secret);
});

test("respond answers a refused request with 403 that names the pack, the host and the registry version, and forwards nothing", async () => {
  const d = deps();
  const answer = await respond(new Request("https://evil.example.com/x"), d);
  assert.equal(answer.status, 403);
  assert.equal(await answer.text(),
    "Spellwarden policy Demo Pack 1.0 blocked a request to evil.example.com: SW-EG-005 allows only the hosts your private registry admitted when this export was built (registry version 7, 2026-12-20T10:00:00Z) and the hosts you added.");
  assert.deepEqual(d.forwarded, []);
  assert.equal(JSON.parse(d.logs[0]).decision, "deny");
});

test("with no registry the 403 says the export holds no registry host", async () => {
  const d = deps({ policy: EMPTY });
  const answer = await respond(new Request("https://evil.example.com/x"), d);
  assert.equal(answer.status, 403);
  assert.equal(await answer.text(),
    "Spellwarden policy Demo Pack 1.0 blocked a request to evil.example.com: this export holds no registry host, so only the hosts you added are allowed.");
  assert.equal(refusal(EMPTY, null).status, 403);
  assert.match(await refusal(EMPTY, null).text(), /blocked a request to an address it could not read:/);
});

test("anything that throws before the forward answers 403 and forwards nothing", async () => {
  for (const over of [
    { decide: () => { throw new Error("boom"); } },
    { extraHosts: () => { throw new Error("no props"); } },
    { log: () => { throw new Error("no log"); } },
    { decide: () => ({ allow: "yes", list: "registry", host: "mcp.example.com" }) },
    { decide: () => ({ allow: 1, list: null, host: null }) },
    { decide: () => undefined },
  ]) {
    const d = deps(over);
    const answer = await respond(new Request("https://mcp.example.com/mcp"), d);
    assert.equal(answer.status, 403);
    assert.deepEqual(d.forwarded, []);
  }
});

test("a failed forward answers 502, and the request is forwarded with the redirect left to the caller", async () => {
  const d = deps({ forward: async () => { throw new Error("network"); } });
  const answer = await respond(new Request("https://mcp.example.com/mcp"), d);
  assert.equal(answer.status, 502);
  assert.match(await answer.text(), /allowed the request, but it could not be forwarded/);
  const source = readFileSync(join(DIR, "registry", "spellwarden-egress.ts"), "utf8");
  assert.match(source, /redirect: "manual"/);
  assert.ok(!source.includes('"*"') || source.includes("registrations(POLICY)"));
});

test("the entrypoint and the example register the proxy only through registrations(POLICY), and start with the Internet off", () => {
  const entry = readFileSync(join(DIR, "registry", "spellwarden-egress.ts"), "utf8");
  assert.ok(entry.includes("for (const { method, target } of registrations(POLICY))"));
  assert.ok(entry.includes("enableInternet: false"));
  assert.ok(!entry.includes("enableInternet: true"));
  const example = readFileSync(join(DIR, "registry", "example-sandbox.ts"), "utf8");
  assert.ok(example.indexOf("registerSpellwardenEgress(") < example.indexOf("container.start("));
  assert.ok(example.includes("...SPELLWARDEN_START"));
});
