// The Worker of the Cloudflare gate (tests/gateway_cloudflare.py): three Durable Objects with one container each, all behind the
// Spellwarden egress proxy, driven by `POST /run/<name>` whose body is a shell script to run inside the container.
//   Sandbox     the example of the export, unchanged: the proxy registered, then the container started with the Internet off
//   Open        the same with enableInternet: true, the control that makes the silence of the other steps mean something
//   Precedence  an intercept for example.com registered before the proxy, to show that it bypasses the proxy for that host
import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";
import { registerSpellwardenEgress, SPELLWARDEN_START } from "./spellwarden/spellwarden-egress.ts";

export { SpellwardenEgress } from "./spellwarden/spellwarden-egress.ts";
export { Sandbox } from "./spellwarden/example-sandbox.ts";

export class Passthrough extends WorkerEntrypoint {
  async fetch(request: Request): Promise<Response> {
    return fetch(request, { redirect: "manual" });
  }
}

async function run(container: any, command: string[]): Promise<string> {
  const process = await container.exec(command);
  const output = await process.output();
  return new TextDecoder().decode(output.stdout) + new TextDecoder().decode(output.stderr);
}

const READY = "for _ in $(seq 1 100); do [ -e /tmp/ready ] && break; sleep 0.2; done; ";

export class Open extends DurableObject<any> {
  async runScript(script: string): Promise<string> {
    const container = (this.ctx as any).container;
    if (!container.running) {
      await registerSpellwardenEgress(container, (this.ctx as any).exports, { extraHosts: ["pypi.org"] });
      container.start({ ...SPELLWARDEN_START, enableInternet: true, image: container.images.base });
    }
    return run(container, ["sh", "-c", READY + script]);
  }
}

export class Precedence extends DurableObject<any> {
  async runScript(script: string): Promise<string> {
    const container = (this.ctx as any).container;
    if (!container.running) {
      await container.interceptOutboundHttps("example.com", (this.ctx as any).exports.Passthrough);
      await registerSpellwardenEgress(container, (this.ctx as any).exports, { extraHosts: ["pypi.org"] });
      container.start({ ...SPELLWARDEN_START, image: container.images.base });
    }
    return run(container, ["sh", "-c", READY + script]);
  }
}

export default {
  async fetch(request: Request, env: any): Promise<Response> {
    const url = new URL(request.url);
    const name = url.pathname.replace(/^\/run\//, "");
    try {
      if (request.method !== "POST" || !["sandbox", "open", "precedence"].includes(name)) {
        return new Response("POST /run/sandbox, /run/open or /run/precedence with a shell script as the body\n", { status: 404 });
      }
      const script = await request.text();
      if (name === "sandbox") {
        const sandbox = env.SANDBOX.get(env.SANDBOX.idFromName("gate"));
        return new Response(await sandbox.run(["sh", "-c", READY + script]));
      }
      const binding = name === "open" ? env.OPEN : env.PRECEDENCE;
      return new Response(await binding.get(binding.idFromName("gate")).runScript(script));
    } catch (error) {
      return new Response("gate failed: " + String(error) + "\n", { status: 500 });
    }
  },
};
