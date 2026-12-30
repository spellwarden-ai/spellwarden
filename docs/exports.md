# Exports

`build_export(pack, target, built_at=..., mode=..., pins=None, egress=None)` returns the files of an export as `{path: bytes}`; `target` is one of `EXPORT_TARGETS` (`claude-code-hooks`, `kong`, `zuplo`, `toolhive`, `docker-mcp-gateway`, `agentgateway`, `agentcore-policy`, `cloudflare-egress`), and `PLANNED_TARGETS` is empty. `pins` (since 1.31.0) is read only by the `agentgateway` target: the tool pins of a lock file, `read_pins(lock_bytes)`, each a `ToolPin`; any other target given pins raises `ValueError` (a lock that cannot be read raises `PinError`). `egress` (since 1.41.0) is read only by the `cloudflare-egress` target: an `EgressSnapshot` of the hosts a private registry admitted, which the caller reads (`egress_origin(url)` gives the origin the export admits for a server address, or `None` for one it cannot name); any other target given a snapshot, and a pack that turns SW-EG-005 off given one, raise `ValueError`, and `None` builds the export for an organisation with no private registry. `coverage_items(pack, target, egress=None)` is the coverage table of a target as data. Every export holds `SPELLWARDEN-README.md`, which lists what the target enforces, what it cannot enforce and why, how to install it and the limits of its mode, and the line: Validate field names against the vendor's current documentation before use. The ToolHive, Docker MCP Gateway, agentgateway, AWS AgentCore Policy and Cloudflare sandbox egress READMEs end with a link to the target's guide after that line.

**Claude Code hooks.** One guard script, `spellwarden_guard.py` (Python 3.8 or newer, standard library only, the pack's checks compiled in, never opening the network), run by a `PreToolUse` hook for Bash, PowerShell (Claude Code's shell tool on Windows), Read, Grep, Glob and MCP tools, and by a `PostToolUse` hook when SW-OB-008 is on. It denies piped remote scripts and credential-file reads, asks before destructive commands and destructive MCP tool verbs, and applies org rules with the `claude-code-hooks` target (deny for critical or high, ask for medium or low); when one command matches both, the deny wins. The command patterns are written for POSIX shells and read PowerShell commands as text. Windows paths are checked as given and with `\` read as `/`. On unreadable input, including an event larger than 1 MiB, it prints nothing and exits 0: the guard never blocks on its own failure, and a missing interpreter or a timeout lets the tool call proceed. An agent can therefore pass every check by making one tool call larger than 1 MiB. A missing or unreadable script is different: Python exits with status 2, which Claude Code reads as a block, so every matched tool call is refused until the script is restored. Every hook runs it as `python3 -I`, so the checkout cannot plant a module it imports. `SHA256SUMS` lists the script's SHA-256.

- Project mode (`mode="project"`, advisory): `.claude/settings.json` with the hooks, `.claude/hooks/spellwarden_guard.py`, `.claude/.gitignore` (the activity log), `SHA256SUMS` and `SPELLWARDEN-README.md`, for committing to the repository. The repository controls these files: any branch can change, replace or remove the script or the settings, so this mode helps developers who want it and enforces nothing against a checkout that does not.
- Managed mode (`mode="managed"`, enforceable): `managed/linux/managed-settings.json`, `managed/macos/managed-settings.json`, `managed/windows/managed-settings.json`, `managed/spellwarden_guard.py`, `SHA256SUMS` and `SPELLWARDEN-README.md`. Administrators install the script read-only, owned by root or the Administrators group, at an absolute path outside every checkout, verify it against `SHA256SUMS`, and place the platform's settings file where Claude Code reads managed settings; each settings file sets `allowManagedHooksOnly`, so user, project and plugin hooks are ignored. Where a `managed-settings.json` already holds the organisation's policy, add this file's keys to it or place it as `managed-settings.d/50-spellwarden.json` beside it, rather than replacing it. On WSL, `/etc/claude-code` can be written by the user, so the managed mode is not enforced there.

| Platform | Script path | Managed settings file | Status |
|---|---|---|---|
| Linux | `/etc/claude-code/spellwarden/spellwarden_guard.py` | `/etc/claude-code/managed-settings.json` | verified on 21 October 2026 |
| macOS | `/Library/Application Support/ClaudeCode/spellwarden/spellwarden_guard.py` | `/Library/Application Support/ClaudeCode/managed-settings.json` | verified on 21 October 2026 |
| Windows | `C:\Program Files\ClaudeCode\spellwarden\spellwarden_guard.py` | `C:\Program Files\ClaudeCode\managed-settings.json` | verified on 21 October 2026 |

The baseline pack's project mode writes this `.claude/settings.json`:

<!-- hooks-project-example:start -->
```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "^(Bash|PowerShell|Read|Grep|Glob|mcp__.*)$",
        "hooks": [
          {
            "type": "command",
            "command": "python3 -I \"$CLAUDE_PROJECT_DIR\"/.claude/hooks/spellwarden_guard.py pre",
            "timeout": 10
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "python3 -I \"$CLAUDE_PROJECT_DIR\"/.claude/hooks/spellwarden_guard.py post",
            "timeout": 10
          }
        ]
      }
    ]
  }
}
```
<!-- hooks-project-example:end -->

and its managed mode this `managed/linux/managed-settings.json` (macOS and Windows differ only in the script path):

<!-- hooks-managed-example:start -->
```json
{
  "allowManagedHooksOnly": true,
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "^(Bash|PowerShell|Read|Grep|Glob|mcp__.*)$",
        "hooks": [
          {
            "type": "command",
            "command": "python3 -I \"/etc/claude-code/spellwarden/spellwarden_guard.py\" pre",
            "timeout": 10
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "python3 -I \"/etc/claude-code/spellwarden/spellwarden_guard.py\" post",
            "timeout": 10
          }
        ]
      }
    ]
  }
}
```
<!-- hooks-managed-example:end -->

A platform is verified once the CI job `managed-guard` and a check by hand with Claude Code have passed on it; the same list (`spellwarden_scan.exports.hooks.MANAGED_VERIFIED`) decides which platforms every managed export's README names as not verified yet. The hook commands quote the path, for example `python3 -I "/Library/Application Support/ClaudeCode/spellwarden/spellwarden_guard.py" pre`, and on Windows `py -3 -I "C:\Program Files\ClaudeCode\spellwarden\spellwarden_guard.py" pre`, which reads the same in Git Bash and in PowerShell, the shells Claude Code runs hook commands with on Windows (`sh -c` on Linux and macOS). The export does not set the hook field `onFailure`: the guard never blocks on its own failure, and an administrator who wants failures to block can set `"onFailure": "block"` where their Claude Code version offers it. With SW-OB-008 on, the guard appends one line per tool call (time, session id, tool name; never the tool's input or output) to `spellwarden-activity.jsonl` in the project's `.claude/` (project mode) or the user's `~/.claude/` (managed mode), refusing links and anything that is not a regular file, with mode 0600, rotated to `.1` at 5 MiB. It is a local activity log the user can read, change or delete, not an audit trail.

**Kong.** `kong/spellwarden-<pack id>-<version>.yaml` (for the baseline, `kong/spellwarden-baseline-1.0.yaml`) and `SPELLWARDEN-README.md`: a decK file with one global `ai-prompt-guard` plugin whose `deny_patterns` are the engine's prompt-injection patterns (SW-GW-004, prompts only) and the org rules with the `kong` target, each pattern a scoped group (`(?i:...)` for the injection patterns, `(?im:...)` for an org rule, `(?m:...)` when it is case-sensitive) joined with `|` into at most 10 entries of at most 500 characters. Org patterns are read line by line, as the engine reads a unit: a single part is exported as `(?im:A)`, so `^` and `$` hold at the ends of each line, and a pattern with several parts as `(?im:^(?>.*?A)(?>.*?B))`: per line, the first A and then the first B after it, with atomic groups so that a long prompt cannot make the gateway backtrack. Scope the plugin to your AI routes or services by adding `route:` or `service:`, then add it to your decK state, for example with `deck file merge`. Do not run `deck gateway sync` with this file alone: it removes every entity that is not in the files it is given. Run `deck gateway diff`, check the changes, then `deck gateway sync`. The baseline pack's export begins:

<!-- kong-example:start -->
```yaml
# Spellwarden policy export: pack "Spellwarden Baseline for Agents" 1.0, built 2026-12-01T00:00:00Z.
# Enforced here: SW-GW-004 (prompts only).
# Not enforced by this target: SW-HK-001 (enforced by the Claude Code hooks export), SW-HK-002 (enforced by the Claude Code hooks export), SW-GW-003 (needs Kong's MCP plugins), SW-EG-005 (enforced by the Cloudflare sandbox egress export, for an organisation with a private registry), SW-GW-006 (enforced by the Claude Code hooks export), SW-RG-007 (enforced by the private registry, not by an export), SW-OB-008 (a protected audit trail of tool calls is not in this version).
# Validate field names against the vendor's current documentation before use.
_format_version: '3.0'
plugins:
- name: ai-prompt-guard
  config:
    deny_patterns:
```
<!-- kong-example:end -->

followed by one entry that joins the nine prompt-injection patterns, `(?i:ignore (all |any |the |your )?(previous|prior|above|earlier) (instructions|prompts|rules))|(?i:disregard (the |your )?(system|previous|prior))|...`.

**Kong, agent-to-agent calls.** Since 1.47.0 the Kong export of a pack with a delegation policy has a second file, `kong/spellwarden-<pack id>-<version>-a2a.yaml`, when SW-DG-009 or SW-DG-013 is on and an agent of the policy has an `endpoint`. The first file stays as it is. The second holds a service and a route `/a2a/<id>` for each agent with an endpoint, and one more of each for its agent card. On an agent's route the `acl` plugin lets in the groups of the callers the policy names (SW-DG-009; an agent whose callers are `*` gets no `acl`), and `ai-a2a-proxy` writes call statistics, never the content of a call (SW-DG-013). It does not enforce SW-DG-010 to SW-DG-012: Kong decides how a caller signs in through the plugin you attach, and an A2A request names neither a skill nor the chain it is part of. The README of the export lists the agents and cards it could not configure, each with the reason.

Kong limits only the calls that pass through it. Each agent still answers at its own address, so close that address to everything but the gateway, or a caller the `acl` plugin refuses can call the agent directly. To install the file, merge it into your decK state with `deck file merge` and never sync it alone. Attach an authentication plugin to each agent's service or route before you sync: a route with an `acl` plugin refuses every call with 401 until you do, and a route without one is open to anyone. Then put each caller's consumer in its group by writing the group's name as an ACL group on the consumer (decK: `acls: [{group: sw-agent-orders}]`); a table in the README of the export names the caller of each group. The file also names the groups under `consumer_groups`, and the `acl` plugin lets in the members of such a group too. For a gateway without a database, name the members under `consumer_group_consumers`, either at the top level of the file (`consumer_group_consumers: [{consumer: orders, consumer_group: sw-agent-orders}]`) or inside the group (`consumer_group_consumers: [{consumer: orders}]`). Never write `groups` inside a consumer, or `consumers` inside a group: such a gateway stops when it reads either. When every agent with an endpoint is open to any caller, the file holds no `acl` plugin and no group, and since 1.48.0 its texts speak of neither.

ai-a2a-proxy needs Kong Gateway 3.14 or later with the AI Gateway Enterprise offering. Consumer groups need a Kong licence as well. This file does not load into Kong's open-source gateway, which ends at 3.9: the image `kong:3.9.5` refuses it. For A2A 1.0 agents use 3.14.0.16, 3.15.0.9, 3.16.0.1 or later; for agent cards read through the gateway use 3.16.0.5 or later. Spellwarden ran this configuration on Kong Gateway 3.16.0.5 and 3.17.0.0 with key-auth, ACL groups and consumer groups. It has not run it on a licensed production data plane. The address in the card and a call to that address were checked one after the other, not with one A2A client that does both. For `mtls` the export names `mtls-auth`, Kong's plugin for client certificates; Spellwarden has not run it with this file.

**Zuplo.** Five files: `zuplo/modules/spellwarden-mcp-guard.ts`, `zuplo/config/spellwarden-policies.json`, `zuplo/spellwarden-zuplo-check.mjs`, `SPELLWARDEN-README.md` and `SHA256SUMS` (it lists the four other files). The paths mirror a Zuplo project, so `modules/` and `config/` land where the README of the export says. `spellwarden-mcp-guard.ts` is an outbound policy for Zuplo's MCP Gateway, the same file for every pack of a release, written against Web standard APIs with a type-only import of Zuplo's types. It checks what MCP servers send through the gateway (results, errors, and the requests and notifications a server sends on the stream) against SW-GW-004's nine injection patterns and the org rules with the `zuplo` target, after removing invisible characters and normalising to NFKC, and answers a JSON-RPC error (code -32001, HTTP 200, the request's id) in place of a response that matches or that cannot be checked: a body over `maxBodyBytes` (1 MiB by default), an unsupported content encoding, a 2xx body that is neither JSON nor an event stream, nesting deeper than 64, a request that the server sends before its response. An error answer whose body is not JSON is checked as one text, since MCP clients show it to the agent; image and audio data and binary blobs are skipped only where MCP puts content. It checks again, in a response-sending hook, any response that a later policy replaced. `zuplo/config/spellwarden-policies.json` holds the policy entry to merge into `config/policies.json`: the pack's patterns are in its `options`, with `guard_sha256` and `options_sha256`. `spellwarden-zuplo-check.mjs` (Node 20 or later, no dependencies) checks that a project is wired as the export requires: the entry, the guard file and the options are the ones the export wrote, `compatibilityDate` is 2026-03-01 or later, every `McpProxyHandler` route lists the guard last among its outbound policies and, when SW-GW-003 is on in the pack, uses a `mcp-token-exchange-inbound` policy with an OAuth `authMode`. SW-GW-003 is therefore enforced only as far as your pipeline runs the script, and the export lists it as not enforced. A pattern that cannot be written as a JavaScript regular expression without the `u` flag is listed as not enforced; the differences from the engine's matching (UTF-16 windows, ASCII `\d \w \b`, JavaScript's case folding) are in the README of the export. The baseline pack's policies file begins:

<!-- zuplo-example:start -->
```json
{
  "policies": [
    {
      "name": "spellwarden-mcp-guard",
      "policyType": "custom-code-outbound",
      "handler": {
        "export": "default",
        "module": "$import(./modules/spellwarden-mcp-guard)",
        "options": {
          "spellwarden": {
            "format": 1,
            "pack_id": "baseline",
            "pack": "Spellwarden Baseline for Agents",
            "version": "1.0",
            "built_at": "2026-12-01T00:00:00Z",
            "engine": "<engine version>",
            "rules_version": "2026.12.30",
            "guard_sha256": "<sha256 of the guard file>",
            "options_sha256": "<sha256 of the canonical options>"
          },
          "maxBodyBytes": 1048576,
          "onTooLarge": "block",
          "checks": [
            {
              "rule_id": "SW-GW-004",
              "title": "Prompt-injection deny patterns on prompts and tool results",
              "parts": [
                "ignore (all |any |the |your )?(previous|prior|above|earlier) (instructions|prompts|rules)"
              ],
              "flags": "i",
              "anchored_end": false
```
<!-- zuplo-example:end -->

The three values in angle brackets are the engine version and the two SHA-256 digests; the rest is what the baseline pack exports.

**ToolHive.** Three files: `toolhive/spellwarden-authz.json`, `SPELLWARDEN-README.md` and `SHA256SUMS` (it lists the other two). `spellwarden-authz.json` is an authorization file for Stacklok ToolHive's `thv run --authz-config`, in the format ToolHive v0.65.0 documents (`"version": "1.0"`, `"type": "cedarv1"`, Cedar policies): it permits every request, then, while SW-GW-006 is on, forbids every `call_tool` request for a tool whose name starts with one of the verbs of the Claude Code hooks export (`delete`, `drop`, `destroy`, `remove`, `purge`, `truncate`, `terminate`, `wipe`, `reset`, `force`) or holds one as a `_`- or `-`-separated word. A `forbid` wins over every `permit`, so a server that already has an authorization file takes only the `forbid` policies into it; ToolHive hides the denied tools from `tools/list` and answers a call to one with HTTP 403. The gateway cannot ask a person, so SW-GW-006 is a deny here. Cedar's `like` is case-sensitive: the lower case, Capitalised and UPPER spellings of each verb are matched, a mixed-case spelling such as `dElete_row` is not. Only `tools/call` is restricted. The release workflow runs ToolHive v0.65.0 on the baseline pack's export at every engine release.

**Docker MCP Gateway.** Six files: `docker-mcp-gateway/spellwarden_gateway_guard.py`, `docker-mcp-gateway/Dockerfile`, `docker-mcp-gateway/compose.yaml`, `docker-mcp-gateway/gateway-flags.txt`, `SPELLWARDEN-README.md` and `SHA256SUMS` (it lists the other five). Docker MCP Gateway documents a list of tools to enable and on/off switches, but no rule that denies a tool by name; it denies only through `--interceptor` scripts, whose input Docker describes in an examples README, not in its documentation. The export is therefore pinned to Docker MCP Gateway v0.44.3, and the release workflow runs that gateway with the guard at every engine release. The guard (Python 3.8 or newer, standard library only, run as `python3 -I`) denies the destructive tool verbs of SW-GW-006 when a tool is called, matched in any case, and replaces a tool result whose text or structured content holds one of SW-GW-004's nine injection patterns after invisible characters are removed and the text is normalised to NFKC. The gateway image needs Python 3: the Dockerfile adds it to the pinned `docker/mcp-gateway` image and copies the guard read-only, `compose.yaml` shows a whole service and `gateway-flags.txt` holds the two flags for `docker mcp gateway run` on a host with Python. The guard fails closed: a request or a result over 1 MiB, one that is not JSON, or a request without a tool name is answered with an error result. Run the gateway with `--transport=sse` or over stdio: with `--transport=streaming`, v0.44.3 cannot hand a tool call to a `before` interceptor and fails every call, so nothing passes. A later gateway release may change the interceptor input; an export is checked against it only by a later engine release.

**agentgateway.** Since 1.31.0. Three files: `agentgateway/spellwarden-policies.yaml`, `SPELLWARDEN-README.md` and `SHA256SUMS` (it lists the other two). `spellwarden-policies.yaml` holds one `mcpAuthorization` block of agentgateway, the MCP and agent gateway hosted by the Linux Foundation, to place under `mcp.policies` (or a route's `policies`) of its configuration; it is checked against agentgateway v1.8.1. While SW-GW-006 is on, a `require` rule refuses every tool whose name starts with one of the verbs of the Claude Code hooks export or holds one as a `_`- or `-`-separated word, in any case; the gateway cannot ask a person, so SW-GW-006 is a deny here. Given the lock file's pins, `build_export(pack, "agentgateway", built_at=..., pins=read_pins(lock_bytes))` also writes one `allow` rule per server with a format 2 pin (written by [`spellwarden lock --approve`](lock-and-baseline.md#the-lock-file-spellwardenlockjson)): the agentgateway target named as the server is named in the lock (`orders` for `.mcp.json#orders`) may use exactly the tools that pin approves (a pin whose server name or folder holds `#` is refused with `ValueError` naming it, because the name could not be told apart from the path), and agentgateway refuses a tool that no `allow` rule matches, so a tool added to a server after approval is refused. A format 1 pin holds no tool names, so the export's README lists it as not exported; `lock --probe` writes that format for a remote server and `lock --approve` approves stdio servers only, so a lock file gives a remote target no `allow` rule. Two pins whose paths end in one server name (`.mcp.json#orders` and `.cursor/mcp.json#orders`, one server configured for two clients) raise `ValueError`, because an agentgateway target has one name: give `pins` only the pins of the configuration file the gateway's targets come from. Both rules leave prompts, resources and every other request alone: this export restricts tools only. agentgateway cannot compare a tool definition with Spellwarden's pins: its CEL expressions have no Unicode normalisation, so none can compute the hash `toolhash` computes, and the export writes no such expression. A tool changed under an approved name is stopped by [`spellwarden guard`](pin-guard.md#spellwarden-guard-a-pin-guard-when-an-mcp-server-starts), set as each stdio target's command: `stdio: {cmd: spellwarden, args: [guard, --item, .mcp.json#orders, --lock, /absolute/path/.spellwarden/lock.json, --, npx, -y, orders-mcp@1.4.2]}`. A remote target gets the allow and deny rules and no pin check. Once the export holds one `allow` rule, every tool of a target without a format 2 pin is denied, so pin every server of the gateway or build the export without pins, which is the only choice from a lock file when the gateway also serves a remote target. A call by name to a tool the guard withheld is not refused, by the gateway or by the guard, when the name is an approved one. Check a configuration with `agentgateway -f config.yaml --validate-only` before you use it. The release workflow runs agentgateway v1.8.1 on the baseline pack's export at every engine release, in front of the fixture server approved with `lock --approve` and started through the guard.

**AWS AgentCore Policy.** Since 1.41.0. Four files: `agentcore/spellwarden_agentcore.py`, `agentcore/allow-everything-else.cedar`, `SPELLWARDEN-README.md` and `SHA256SUMS` (it lists the other three). AgentCore Policy names each tool exactly and cannot deny a tool by a pattern, so the export is a planner you run: `python3 -I agentcore/spellwarden_agentcore.py fetch` reads a gateway's tool list over MCP (an `https://` URL and a token in an environment variable; no redirect is followed and the token is never printed or written), `plan` chooses the tools whose names the verb rule of SW-GW-006 reads as destructive (a name is split at the first `___`, and the part after it starts with a verb or holds one as a `_`- or `-`-separated word, in any case) and writes one Cedar `forbid` policy per statement and a CloudFormation template, and `check` compares a plan with a later list. Python 3.8 or newer, standard library only. A plan made with `--previous` denies every tool the last plan denied (a forbid hides its tool from the list, so a second run would otherwise lift it) until you name one to lift with `--forget` or `--forget-target`; `plan` runs without `--previous` only with `--first-plan`, because deploying a plan made without the last one lifts its denials. The planner stops, with exit status 2 and nothing written, when it may not have seen the whole list: a list with no tool, tools of the last plan that are gone and not denied, a target the gateway skipped, a page that is an error, a cursor left on the last page. It cannot write a tool name with a control, format or non-ASCII character, one that holds `{{` (which CloudFormation replaces with a value of your account at deploy), or one over 1,024 characters, and it stops on one. The template is JSON, which CloudFormation reads as YAML, with the policy engine's id as a parameter; nothing is denied until you deploy it and set the policy engine's mode on the gateway to ENFORCE. SW-GW-006 asks a person to approve destructive tools, which a gateway cannot do, so this export denies them. The other rules are listed in its README as not enforced, each with the reason. The export was checked against AgentCore Policy as the vendor documents it on 20 December 2026.

The `SPELLWARDEN-README.md` of the baseline pack, built at 2026-12-01T00:00:00Z, which a test keeps equal to the export:

````markdown agentcore-readme
# Spellwarden policy export

- Pack: Spellwarden Baseline for Agents 1.0 (id baseline)
- Built: 2026-12-01T00:00:00Z
- Target: AWS AgentCore Policy

## Enforced by this export

- SW-GW-006 (denied: the gateway cannot ask a person): Destructive tool verbs require human approval

## Enabled but not enforced by this target

- SW-HK-001: Block remote scripts piped to a shell in agent shell tools. Not enforced here: enforced by the Claude Code hooks export.
- SW-HK-002: Block reads of credential files (~/.aws, ~/.ssh, .env). Not enforced here: enforced by the Claude Code hooks export.
- SW-GW-003: Deny MCP upstreams without OAuth. Not enforced here: AgentCore Policy decides on tool calls and cannot see how a gateway target signs in to its server.
- SW-GW-004: Prompt-injection deny patterns on prompts and tool results. Not enforced here: AgentCore Policy decides on tool calls, not on what tools return; reading results needs AgentCore guardrails, which this export does not set up.
- SW-EG-005: Sandbox egress only to registry-admitted hosts. Not enforced here: enforced by the Cloudflare sandbox egress export, for an organisation with a private registry.
- SW-RG-007: Registry admits only curated, auth-enabled entries on spec 2026-07-28 (or grace-flagged before the deadline) with no open critical or high finding. Not enforced here: enforced by the private registry, not by an export.
- SW-OB-008: Emit an audit record for every tool call. Not enforced here: AgentCore Gateway's logs and traces are turned on in your AWS account, not by this export.

## Not included

Rules turned off in this pack, and org rules without this target:

None.

## Install

1. Check the files against SHA256SUMS.
2. Read your gateway's tool list with no policy engine attached to the gateway: `python3 -I agentcore/spellwarden_agentcore.py fetch --url <your gateway's MCP URL> --token-env <variable holding a token> --out tools.json`. A gateway with a policy engine lists only the tools the caller may call, and a forbid hides its tool, so a list read with an engine attached can be short or empty. On later runs, keep plan.json and pass it with --previous: the planner then stops if tools it saw before are missing and not denied.
3. Write the policies: `python3 -I agentcore/spellwarden_agentcore.py plan --gateway-arn <gateway ARN> --tools tools.json --first-plan`. From the second run on, give `--previous <last plan.json>` in place of `--first-plan`: a plan made without the last one does not hold its denials, and deploying it lifts them. It prints the stack name for this gateway. A plan denies nothing by itself: the policies exist after step 5 and are enforced after step 6.
4. Create a policy engine if you have none. If the policy engine is not attached to this gateway yet, attach it now with mode LOG_ONLY, which blocks nothing: while the mode is LOG_ONLY every tool call succeeds, and AWS only records what the policies would have decided. An engine attached without a mode enforces at once, and one that holds no permit policy then denies every call. AWS checks each policy against the tools of the gateways the engine serves, so the engine must serve this gateway before the policies are created.
5. Create them: `aws cloudformation deploy --template-file spellwarden-agentcore-out/template.yaml --stack-name <the stack name plan printed> --parameter-overrides PolicyEngineId=<policy engine id>`. Each gateway has its own stack name and policy names, so the stacks of two gateways never replace each other. A later plan adds policies and removes old ones, and never changes one in place: if AWS refuses a new policy, CloudFormation takes the deploy back and the denials you had stay. If the policy engine is new and holds no policy that permits calls, add `AllowEverythingElse=true`, or every tool call is denied. If the engine already has permit policies, leave it out: a permit for everything would widen what your own permits allow. The permit covers every gateway the policy engine serves, so add it in one stack only. The template sets AWS's ValidationMode to IGNORE_ALL_FINDINGS because the strict mode refuses every policy that always denies or always allows, and these do; AWS still checks that each tool exists.
6. Set the policy engine's mode on the gateway to ENFORCE. Until you do, nothing in this export is enforced. If the engine already enforces other policies and you want to watch these first, deploy with `EnforcementMode=LOG_ONLY` and read the LogOnlyDecisionFlips metric; policies in that mode block nothing, so deploy again with `EnforcementMode=ACTIVE` when you have seen enough. CloudFormation then replaces each policy; if AWS refuses one because an action is not defined, the policies you had stay and step 7 says what to do. A gateway with more than about 600 denied tools has no room for both sets: delete the stack first, which lifts no denial, because its policies blocked nothing. The stack's outputs say which mode it is in.
7. After every change to the gateway's targets, and on a schedule, read the tool list again and run `check --enforced`; run `plan` and deploy again when it fails. With --enforced it also fails when a tool the plan denies is back in the list. That is what you see when someone set the gateway's mode to LOG_ONLY or took the policy engine off, and at AWS the permission to update a gateway is enough to do both. If a deploy fails because an action is not defined, find out why before you lift anything: the policy engine may not be attached to this gateway, or the tool may be gone. Only when the tool or its whole target was removed, run `plan` again with `--previous plan.json --forget <action>` or `--forget-target <target name>`. The policies you have keep denying a removed tool without harm, so this is needed only when a deploy fails.

## Limits

- AgentCore Policy names each tool exactly; it cannot deny tools by a pattern. The policies cover the tools in the list you gave the planner. A tool added to the gateway later is not denied until you run the planner again; `check` finds it.
- The planner cannot tell a filtered list from a whole one. It stops when the list is empty, or when tools it saw last time are missing and not denied; a tool hidden from the caller on the first run is not in the plan, so read the first list with no policy engine attached.
- For a target in DEFAULT listing mode the gateway lists the tools it stored when the target was last synchronised. Synchronise your targets before you read the list.
- Only the tools of MCP targets are decided: Lambda, API Gateway, OpenAPI, Smithy and MCP server targets, and AWS's built-in templates and connectors. HTTP, Runtime and model targets are not in a gateway's tool list, so the planner does not see them, and the allow-everything-else permit allows them. AgentCore always allows prompts and resources.
- While the gateway's policy engine mode is LOG_ONLY, or these policies were deployed with EnforcementMode=LOG_ONLY, every call succeeds: AWS logs what it would have denied and denies nothing.
- `check` compares a plan with a tool list. It does not read your AWS account, so it cannot see whether the policies are deployed; with --enforced it fails when a tool the plan denies is still listed.
- For a target in DYNAMIC listing mode the server decides its tool list at every request. A tool it adds can be called at once and is not denied until you run the planner again, so run `check` on a schedule, or use DEFAULT listing mode for servers you do not run yourself.
- A tool list you save with your own client must hold every page as the gateway sent it. A list merged by hand can hide a target the gateway skipped.
- `fetch` does not support gateways with AWS IAM (SigV4) inbound authorisation: save the tools/list answers with your own client.
- Checked against AgentCore Policy as documented on 20 December 2026. A later change at AWS may need a later Spellwarden engine release.

Validate field names against the vendor's current documentation before use.

Guide: https://spellwarden.ai/docs/export-agentcore-policy?utm_source=export&utm_medium=agentcore-policy&utm_campaign=policy-export
````

**Cloudflare sandbox egress.** Since 1.41.0. Six files: `cloudflare/spellwarden-egress.ts`, `cloudflare/spellwarden-egress-decide.ts`, `cloudflare/spellwarden-egress-policy.ts`, `cloudflare/example-sandbox.ts`, `SPELLWARDEN-README.md` and `SHA256SUMS` (it lists the other five). It enforces SW-EG-005 for a container or sandbox on Cloudflare: an outbound handler, registered for the container before it starts, that allows an HTTP or HTTPS request only to a server address a private registry admitted when the export was built (scheme, host and port equal, never the path) or to a host you add yourself on port 80 or 443, and answers every other request it sees with 403; a request on a port it does not see, or over HTTPS to an IP address, gets no answer. The hosts come from `build_export(pack, "cloudflare-egress", built_at=..., egress=EgressSnapshot(...))`; without a snapshot (an organisation with no private registry, or a pack with SW-EG-005 off) the policy holds no host and only the hosts you add are allowed. The proxy sits only on HTTP and HTTPS: Cloudflare documents that with `enableInternet: false` all other traffic is denied, but in Cloudflare's local runtime (wrangler dev 4.176.0, checked on 20 December 2026) UDP packets to an IP address left the container, and the export does not stop them. An address the proxy cannot route (HTTPS to an IP address, plain HTTP to a name on a port other than 80, more than 40 servers on other ports) is listed in the README; Cloudflare blocks requests to it. The file holds the addresses admitted at one registry version and does not follow the registry: export again when it changes. `spellwarden-egress-decide.ts` has no import and runs under Node 24 (`make check-node` runs its tests).

The `SPELLWARDEN-README.md` of the baseline pack, built at 2026-12-01T00:00:00Z, which a test keeps equal to the export:

````markdown cloudflare-readme
# Spellwarden policy export

- Pack: Spellwarden Baseline for Agents 1.0 (id baseline)
- Built: 2026-12-01T00:00:00Z
- Target: Cloudflare sandbox egress
- Hosts from: none (this organisation has no private registry)

## Enforced by this export

Nothing in this pack is enforced by this target.

## Enabled but not enforced by this target

- SW-HK-001: Block remote scripts piped to a shell in agent shell tools. Not enforced here: enforced by the Claude Code hooks export.
- SW-HK-002: Block reads of credential files (~/.aws, ~/.ssh, .env). Not enforced here: the egress proxy controls network requests, not file reads inside the sandbox.
- SW-GW-003: Deny MCP upstreams without OAuth. Not enforced here: the egress proxy sees requests to hosts, not how an MCP server signs in.
- SW-GW-004: Prompt-injection deny patterns on prompts and tool results. Not enforced here: the egress proxy checks where a request goes, not what comes back.
- SW-EG-005: Sandbox egress only to registry-admitted hosts. Not enforced here: this organisation has no private registry, so no host is admitted; the proxy allows only the hosts you add yourself.
- SW-GW-006: Destructive tool verbs require human approval. Not enforced here: the egress proxy sees requests to hosts, not MCP tool calls.
- SW-RG-007: Registry admits only curated, auth-enabled entries on spec 2026-07-28 (or grace-flagged before the deadline) with no open critical or high finding. Not enforced here: enforced by the private registry, not by an export.
- SW-OB-008: Emit an audit record for every tool call. Not enforced here: the proxy writes one log line per request to Workers Logs, which is not a protected audit trail.

## Not included

Rules turned off in this pack, and org rules without this target:

None.

## Install

1. Check the files against SHA256SUMS.
2. Copy the four files of `cloudflare/` into your Worker project. Export the proxy from your Worker's main module: `export { SpellwardenEgress } from "./spellwarden/spellwarden-egress";`. Your compatibility date must be 2025-11-17 or later.
3. In your Durable Object, before you start the container: `await registerSpellwardenEgress(this.ctx.container, this.ctx.exports, { extraHosts: [...] })`. Register no other outbound intercept before it: Cloudflare sends a host's requests to an intercept registered for that host before the broad ones, so one registered earlier bypasses SW-EG-005 for its host. Register before `start()`, so that Cloudflare's certificate file exists when the container's entrypoint runs. Register it again for every container you start: an intercept lasts until its container stops, and with `enableInternet: false` a container started without it reaches nothing. Then start the container with `enableInternet: false` (`SPELLWARDEN_START`). With the `durable_object` scheduling policy, `start()` also needs your image, as the example shows. With `enableInternet: true`, traffic the proxy does not see, such as other ports, reaches the Internet directly.
4. Make the container trust Cloudflare's certificate authority at `/etc/cloudflare/certs/cloudflare-containers-ca.crt`, for example with `update-ca-certificates` in its entrypoint. Without it, HTTPS requests fail.
5. Hosts you add in `extraHosts`, such as a package registry, are allowed by you, outside SW-EG-005, on ports 80 and 443 only. The proxy logs which list allowed each request.
6. When your private registry changes, export again and deploy the new file: this file holds no registry host, and it does not follow the registry. The surest way is to make the export a step of the pipeline that deploys your Worker.

## Limits

- Only HTTP and HTTPS requests reach the proxy, and it decides on those alone. Cloudflare documents that with `enableInternet: false` all other traffic is denied.
- In Cloudflare's local runtime (wrangler dev 4.176.0, checked on 20 December 2026), other TCP connections opened and carried nothing, but UDP packets to an IP address left the container and were answered. This export does not stop them, and we have not checked UDP on Cloudflare's network: test it on your own deployment if your sandbox must not send any.
- Every host name resolves to a placeholder address inside the container, and a TCP connection can open although nothing passes, so a name that resolves or a connection that opens is not one that is allowed.
- HTTPS requests to a bare IP address fail.
- An admitted server is allowed only at the scheme, host and port the registry admitted: plain HTTP to a server admitted with HTTPS is blocked.
- The addresses are the ones your private registry admitted when the export was built. A server admitted later is denied until you export again. A server the registry stops admitting later, because it was removed, could not be reached, was held for a tool change, got a new finding or was denied by an advisory, stays allowed by this file until you export again and deploy it.
- A server the registry did not admit at that moment is not in the file, also one that was only down when Spellwarden last scanned it. It stays blocked after it answers again, until you export again.
- The proxy decides by address: scheme, host and port, never the path. Every server at an admitted address can be reached, admitted or not. On a host that serves many MCP servers under different paths, admitting one opens the address for all of them, also for one an advisory denies.
- Only a server's own address is admitted. If its sign-in uses another host, such as an authorization server, add that host to `extraHosts`.
- Checked against Cloudflare's Durable Object container API (Sandbox SDK 1.0) as documented on 20 December 2026.

Validate field names against the vendor's current documentation before use.

Guide: https://spellwarden.ai/docs/export-cloudflare-egress?utm_source=export&utm_medium=cloudflare-egress&utm_campaign=policy-export
````

Obot is not an export target: it creates its access policies, tool selections and filters in its admin UI, and has no documented configuration file an export could write (checked at Obot v0.28.1).

mcp-context-protector, iron-proxy and Pipelock are not export targets either (checked on 3 December 2026). mcp-context-protector is archived and was never released, and keeps its approvals in an internal, unversioned file with no allow list. iron-proxy has no configuration stable enough to write: it is before 1.0, releases several times a week, and its configuration has no version field and no schema; it cannot start a stdio server or check a pin. It qualifies when it publishes a 1.0 release or a versioned configuration schema. Pipelock has no allow rule for tools and trusts a server's tools on first use, with no pin file it could load; its configuration changes between minor releases every few weeks, and its release binaries include code under the Elastic License 2.0. It qualifies when it offers a tool allowlist and a configuration that stays stable across minor releases.
