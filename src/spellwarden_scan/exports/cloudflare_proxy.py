"""The text of the two TypeScript files of the Cloudflare sandbox egress export that never change, and of the example (1.41.0).

Held as Python strings because the engine opens no file. `DECIDE_TS` has no import, so Node 24 reads it as it is (the tests run it
with `node --test`) and Cloudflare's bundler does too; `EGRESS_TS` is the thin entrypoint that `cloudflare:workers` supplies the
base class of, and so is read by Cloudflare only."""
from __future__ import annotations

DECIDE_TS = r"""// Spellwarden egress proxy, decision module (SW-EG-005). The same file for every pack: the addresses are in
// spellwarden-egress-policy.ts. No imports, so Node 24 and Cloudflare's bundler both read it as it is.

export type PortTarget = { origin: string; method: "https" | "http"; target: string };
export type Policy = {
  pack: string;
  version: string;
  built: string;
  registry_version: number | null;
  origins: string[];
  port_targets: PortTarget[];
  unroutable: { origin: string; reason: string }[];
};
export type Decision = { allow: boolean; list: "registry" | "extra" | null; host: string | null };
export type Registration = { method: "interceptOutboundHttps" | "interceptOutboundHttp" | "interceptAllOutboundHttp"; target: string | null };
export type Deps = {
  policy: Policy;
  extraHosts: () => unknown;
  decide: (url: string, policy: Policy, extraHosts: unknown) => Decision;
  forward: (request: Request) => Promise<Response>;
  log: (line: string) => void;
};

const LABEL = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
const NAME = new RegExp("^" + LABEL + "(?:\\." + LABEL + ")*$");
const PATTERN = new RegExp("^\\*\\." + LABEL + "(?:\\." + LABEL + ")*$");
const IPV4 = /^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$/;

const refuse: Decision = { allow: false, list: null, host: null };

// An entry of extraHosts is a plain lower-case host name, a *.name pattern or an IPv4 address, and nothing else: no port,
// no path, no space. Anything else is ignored (and counted by ignoredCount), never read as a wider rule.
function validEntry(entry: unknown): entry is string {
  return typeof entry === "string" && entry.length <= 253 && (NAME.test(entry) || PATTERN.test(entry) || IPV4.test(entry));
}

function entries(extraHosts: unknown): unknown[] {
  return Array.isArray(extraHosts) ? extraHosts : [];
}

export function ignoredCount(extraHosts: unknown): number {
  return entries(extraHosts).filter((entry) => !validEntry(entry)).length;
}

function matches(host: string, entry: string): boolean {
  if (entry.startsWith("*.")) return host.endsWith(entry.slice(1)) && host !== entry.slice(2);
  return host === entry;
}

// The decision for one request URL: allowed to an address of the registry snapshot (scheme, host and port all equal), or to a host
// of extraHosts on the default port. Every other request, and every URL that cannot be read, is refused.
export function decide(url: string, policy: Policy, extraHosts: unknown): Decision {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return refuse;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return refuse;
  let host = parsed.hostname.toLowerCase();
  if (host.endsWith(".")) host = host.slice(0, -1);
  if (host === "") return refuse;
  const origin = parsed.protocol + "//" + host + (parsed.port === "" ? "" : ":" + parsed.port);
  if (policy.origins.includes(origin)) return { allow: true, list: "registry", host };
  if (parsed.port === "" && (NAME.test(host) || IPV4.test(host))) {
    for (const entry of entries(extraHosts)) {
      if (validEntry(entry) && matches(host, entry)) return { allow: true, list: "extra", host };
    }
  }
  return { allow: false, list: null, host };
}

// The intercepts to register, in this order: each port target, then every HTTPS request on port 443, then every HTTP request on
// port 80. Cloudflare sends a request to the first matching intercept, so the specific ones go first.
export function registrations(policy: Policy): Registration[] {
  const found: Registration[] = policy.port_targets.map((entry) => ({
    method: entry.method === "https" ? "interceptOutboundHttps" : "interceptOutboundHttp",
    target: entry.target,
  }));
  found.push({ method: "interceptOutboundHttps", target: "*" });
  found.push({ method: "interceptAllOutboundHttp", target: null });
  return found;
}

export function refusal(policy: Policy, host: string | null): Response {
  const where = host === null ? "an address it could not read" : host;
  const reason =
    policy.registry_version === null
      ? "this export holds no registry host, so only the hosts you added are allowed."
      : "SW-EG-005 allows only the hosts your private registry admitted when this export was built (registry version " +
        policy.registry_version + ", " + policy.built + ") and the hosts you added.";
  const body = "Spellwarden policy " + policy.pack + " " + policy.version + " blocked a request to " + where + ": " + reason;
  return new Response(body, { status: 403, headers: { "content-type": "text/plain" } });
}

// What the proxy does with one request. Everything before the forward runs inside one try: whatever throws there (the decision,
// the props, the log line) answers 403, as a refusal does, because Cloudflare does not say what becomes of a request whose handler
// throws. Only an answer that is exactly `allow: true` is forwarded.
export async function respond(request: Request, deps: Deps): Promise<Response> {
  let host: string | null = null;
  try {
    const extraHosts = deps.extraHosts();
    const decision = deps.decide(request.url, deps.policy, extraHosts);
    host = decision.host;
    deps.log(
      JSON.stringify({
        spellwarden: "egress",
        decision: decision.allow === true ? "allow" : "deny",
        host: decision.host,
        list: decision.list,
        method: request.method,
        ignored: ignoredCount(extraHosts),
      }),
    );
    if (decision.allow !== true) return refusal(deps.policy, host);
  } catch {
    return refusal(deps.policy, host);
  }
  try {
    return await deps.forward(request);
  } catch {
    return new Response("Spellwarden policy " + deps.policy.pack + " allowed the request, but it could not be forwarded.", {
      status: 502,
      headers: { "content-type": "text/plain" },
    });
  }
}
"""

EGRESS_TS = r"""// Spellwarden egress proxy for Cloudflare Sandboxes and Containers (SW-EG-005). The same file for every pack.
//
//   export { SpellwardenEgress } from "./spellwarden/spellwarden-egress";   // in your Worker's main module
//   await registerSpellwardenEgress(this.ctx.container, this.ctx.exports, { extraHosts: ["pypi.org"] });
//   container.start({ ...SPELLWARDEN_START });
import { WorkerEntrypoint } from "cloudflare:workers";
import { decide, registrations, respond } from "./spellwarden-egress-decide.ts";
import { POLICY } from "./spellwarden-egress-policy.ts";

// Start the container with the Internet off: only what an outbound handler intercepts then leaves it.
export const SPELLWARDEN_START = { enableInternet: false } as const;

export class SpellwardenEgress extends WorkerEntrypoint {
  async fetch(request: Request): Promise<Response> {
    return respond(request, {
      policy: POLICY,
      extraHosts: () => ((this.ctx as any).props as { extraHosts?: unknown } | undefined)?.extraHosts,
      decide,
      forward: (forwarded) => fetch(forwarded, { redirect: "manual" }),
      log: (line) => console.log(line),
    });
  }
}

// Register the proxy for every HTTP and HTTPS request of the container. Register it before any other outbound intercept and
// before start(): an intercept registered earlier for a host receives that host's requests, and the proxy never sees them.
export async function registerSpellwardenEgress(
  container: any,
  exports: any,
  options?: { extraHosts?: string[] },
): Promise<void> {
  const handler = exports.SpellwardenEgress({ props: { extraHosts: options?.extraHosts ?? [] } });
  for (const { method, target } of registrations(POLICY)) {
    if (method === "interceptAllOutboundHttp") await container.interceptAllOutboundHttp(handler);
    else if (method === "interceptOutboundHttp") await container.interceptOutboundHttp(target, handler);
    else await container.interceptOutboundHttps(target, handler);
  }
}
"""

EXAMPLE_TS = r"""// An example Durable Object for Cloudflare Sandboxes and Containers (Sandbox SDK 1.0) that runs a command in a container whose
// outbound HTTP and HTTPS requests all pass the Spellwarden egress proxy. Adapt it; keep the order of the three steps.
import { DurableObject } from "cloudflare:workers";
import { registerSpellwardenEgress, SPELLWARDEN_START } from "./spellwarden-egress.ts";

// The proxy is an entrypoint of your Worker: export it from the Worker's main module, as here.
export { SpellwardenEgress } from "./spellwarden-egress.ts";

export class Sandbox extends DurableObject<any> {
  async run(command: string[]): Promise<string> {
    const container = (this.ctx as any).container;
    if (!container.running) {
      // 1. Register the proxy before any other outbound intercept and before start(): Cloudflare sends a host's requests to an
      //    intercept registered for that host before the broad ones, and the certificate file of the HTTPS intercept must be
      //    there when the container's entrypoint runs. Register it again for every container you start.
      await registerSpellwardenEgress(container, (this.ctx as any).exports, { extraHosts: ["pypi.org", "files.pythonhosted.org"] });
      // 2. Start the container with enableInternet: false. `image` is for the durable_object scheduling policy; leave it out under
      //    the deprecated default policy, whose image is in the Worker's configuration.
      container.start({ ...SPELLWARDEN_START, image: container.images.base });
    }
    const process = await container.exec(command);
    const output = await process.output();
    return new TextDecoder().decode(output.stdout) + new TextDecoder().decode(output.stderr);
  }
}
"""

__all__ = ["DECIDE_TS", "EGRESS_TS", "EXAMPLE_TS"]
