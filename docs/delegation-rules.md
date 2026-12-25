# Delegation rules

Since 1.47.0 the scanner can check agent-to-agent calls against a delegation policy: a list of the agents your agents may call over A2A, with who may call each one, which skills may be handed to it, how a caller signs in and how long a chain of calls may grow. The A2A protocol has no field for the caller, the chain of calls or the skill a request asks for, so a gateway cannot check all of this on the wire. The scanner judges what repositories declare instead: the agents a repository lists in `a2a.agents`, and the agent cards. Without a policy none of the rules below runs and nothing in a report changes.

The policy is a JSON file in the repository that `a2a.policy` names:

```yaml
# .spellwarden/config.yml
version: 1
a2a:
  agents:                               # the agents this repository calls
    - https://billing.example.com/
  policy: .spellwarden/delegation.json  # the delegation policy
```

In connected mode the policy of the organisation's pack (see [Policy packs](org-rules.md#policy-packs)) comes before it: when the pack holds one, `a2a.policy` is not used. This is a whole policy file. Every key is required, and the file is strict JSON in UTF-8:

<!-- delegation-example:start -->
```json
{
  "max_chain": 3,
  "accept_identities": ["oauth2", "openid_connect", "mtls"],
  "agents": [
    {
      "id": "archive",
      "name": "Archive agent",
      "card_url": "https://archive.example.com/",
      "endpoint": null,
      "signing_key": null,
      "callers": ["agent:billing"],
      "skills": ["store-document"],
      "runtime_service": null,
      "repository": null
    },
    {
      "id": "billing",
      "name": "Billing agent",
      "card_url": "https://billing.example.com/",
      "endpoint": "https://billing.example.com/a2a/v1",
      "signing_key": "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs",
      "callers": ["agent:orders", "repo:github:github.com/example/storefront"],
      "skills": ["create-invoice", "get-invoice"],
      "runtime_service": "billing-agent",
      "repository": "github:github.com/example/billing-service"
    },
    {
      "id": "orders",
      "name": "Orders agent",
      "card_url": "https://orders.example.com/",
      "endpoint": "https://orders.example.com/a2a",
      "signing_key": null,
      "callers": ["*"],
      "skills": ["*"],
      "runtime_service": "orders-agent",
      "repository": "github:github.com/example/orders-service"
    }
  ]
}
```
<!-- delegation-example:end -->

- `max_chain`: the most calls a chain may have, from 1 to 5, or null for no limit.
- `accept_identities`: the ways to sign in that the policy accepts, by the security schemes of an agent card, in this order: `api_key`, `http_bearer` (HTTP authentication with the scheme `bearer`), `http_other` (HTTP authentication with any other scheme), `oauth2`, `openid_connect` and `mtls` (a client certificate).
- `agents`: at most 100 agents, in the order of their ids. A policy with an empty list governs no call.
- `id`: 1 to 40 lower-case letters, digits or hyphens, starting with a letter or a digit; other agents name this one as `agent:<id>`.
- `name`: the name people read, at most 80 characters.
- `card_url`: the `https://` address at which the agent's card is read, written as in `a2a.agents`: the full address of the card, or one that ends in `/`. An entry of `a2a.agents` is this agent when both lead to the same card address. Capitals in the host, a written-out port 443 and the order of the query make no difference; any other spelling is another agent, which the policy does not list.
- `endpoint`: the `https://` address that takes the agent's calls, or null. A card in a repository belongs to this agent when it declares this address, and the Kong export forwards calls to it.
- `signing_key`: the RFC 7638 thumbprint of the key that must sign the agent's card, or null when any card will do.
- `callers`: who may call the agent, at most 50: `*`, `agent:<id>` for another agent of the policy, or `repo:<repository>` for the agent built from a repository (`repo:github:github.com/owner/name`, `repo:gitlab:gitlab.com/group/project`). `*` is any caller outside the policy, such as a person's client or a repository that builds none of its agents; an agent of the policy is not among them and must be named. `*` stands alone in the list, so a list that names callers replaces it.
- `skills`: the ids of the skills that may be handed to the agent, at most 100, or `*` alone for every skill.
- `runtime_service`: the `service.name` this agent has in runtime traces when it calls others, or null. The scanner does not use it.
- `repository`: the repository the agent is built from, or null. A run in that repository is the caller `agent:<id>`.

**The chain check.** A chain starts with a call from outside the policy (a caller `*` or `repo:...`) and goes on wherever the policy lets one agent call the next. When `max_chain` is set, a policy in which a call from outside can lead into a loop or a longer chain is refused before any rule runs, with one of these messages: "The agents this pack allows can call each other in a loop: billing, ledger, billing. Remove a caller to break it." or "The agents this pack allows can form a chain of 4 calls (outside, orders, billing, ledger, archive), longer than the limit of 3. Remove a caller or raise the limit." (They say "pack" for a policy file too.) A caller `repo:...` counts as a call from outside, also when the policy says that this repository builds one of its agents. Name that agent (`agent:<id>`) as the caller to have the call counted in the chain. A call the policy does not allow is a finding of SW-A2A-020.

**A policy that cannot be read** is the error `settings_invalid` and exit 2, and the message names `a2a.policy` and what is wrong: a policy your team wrote must not turn into no policy. On a pull or merge request scanned with `--config`, so is a `.spellwarden/config.yml` of the base revision that cannot be read and seems to name a policy; with a credential it is an error in either case. Without one, a file that does not seem to name a policy is the notice `a2a_base_settings_unread`. A file that is not in the revision read is the notice `a2a_policy_missing`, and no delegation rule runs.

**The rules.** Four rules compare a repository with the policy:

- `SW-A2A-020` (high), "Repository calls an agent the delegation policy does not allow": an entry of `a2a.agents` that is not an agent of the policy, that is an `http://` address (the policy names agents by `https://` address only), or that is an agent whose callers do not include this repository. It needs only the settings, not `--probe`.
- `SW-A2A-021` (medium), "Agent offers skills the delegation policy does not allow to be delegated to it": the card of an agent of the policy declares a skill whose id is not among the agent's `skills`, one finding for each.
- `SW-A2A-022` (high), "Agent accepts a caller identity the delegation policy does not accept": the card, or a skill the policy allows, lists a way to sign in that uses none of the kinds in `accept_identities`, or one that asks for nothing. A skill the policy allows that asks for nothing itself is reported too when the card asks for nothing either and another skill does ask. A card that declares no authentication at all is reported once for the whole card, beside SW-A2A-007, which is medium and needs no policy.
- `SW-A2A-023` (high), "Agent card not signed by the key the delegation policy names": the agent has a `signing_key`, and its card is unsigned, its signature does not verify, or another key signed it. The scanner reads the first five signatures of a card and judges by those, so the signature by the named key must be among them.

The last three read the card: a card of the repository whose address is the `endpoint` of an agent of the policy, or the card of an agent in `a2a.agents`, which is fetched only under `--probe`. At the default `--fail-on high` the three high rules fail a scan and SW-A2A-021 is shown. At most 20 findings of a rule are kept for one agent, and the notice `findings_truncated` counts the rest.

**Who the repository is.** The scanner takes the repository's name from the CI run and compares it with `callers` and `repository` in the policy, never from an agent card: a card is the repository's own text, so a repository could otherwise become any caller by committing one. A local run outside CI does not know the repository, so a call to an agent whose callers are named is not judged there (`a2a_caller_unknown`). Nor is a call to an agent with the callers `*` when the policy says of any of its agents which repository builds it: that may be this repository, and `*` does not cover an agent of the policy. A repository that lists the agent the policy says it builds is a caller of it like any other and gets SW-A2A-020: name the repository (`repo:...`) among that agent's callers, or accept the finding in the baseline.

**On a pull or merge request.** What judges a request is never the request's own: the policy, the keys and the agents that are fetched come from the base revision, so a new or changed policy file applies once it is merged. (A scan with `--staged` reads the policy file and the keys from the index: see [What a scan reads](what-a-scan-reads.md#what-a-scan-reads).) What the request adds is judged: the agents in the `a2a.agents` of its own `.spellwarden/config.yml` that the base revision does not list. They are read for their addresses only, never fetched and never looked up, and the report shows them as skipped with the reason `from_request`. A finding on an agent the request adds counts and can fail the request; a finding on an agent that was there before is shown and counts on the next push. A settings file of the request that cannot be read, or an `a2a` mapping in it that is not valid or has over 20 entries in `agents`, is the error `settings_invalid` (exit 2). When the base revision cannot be read there is no policy file either, so no delegation rule runs; in connected mode every agent of the request's file then counts as added.

**What was not judged.** The scanner never calls an agent `allowed` when it did not read the agent's card in full. Each agent of a report has one of the values `allowed`, `allowed_unchecked`, `not_allowed`, `not_judged`, `governed` and `not_governed`, and the notices `a2a_caller_unknown`, `a2a_policy_missing`, `a2a_policy_ignored` and `a2a_policy_agent_card_missing` say what was left out; [Checking A2A agent cards](agent-cards.md#checking-a2a-agent-cards) has a line on each. A remote card that could not be fetched, or a key set that could not be read, never fails a build.

**Accepting a finding.** The baseline accepts a finding of these rules like any other. The `baseline` commands do not know which repository they run in, so give them the fingerprint and the rule from the report of a CI run: `spellwarden baseline add --fingerprint FP --rule SW-A2A-020 --reason "..."`.

**Starting with a policy.** In each team, list the agents your repositories already call before you turn a policy on, and put each one you want to keep into it, with its callers: each call the policy leaves out fails the next push. That holds for an organisation's pack too, in every connected repository.

**Finding a key's thumbprint.** Run the scanner with a policy in which the agent's `signing_key` is null, and with the keys that verify the card (`a2a.keys`, or `--probe` for a key set the card names). In the JSON report the verified signature then has the member `key_thumbprint`. Check with whoever runs the agent that the key is theirs before you write its thumbprint into the policy.

**What the rules do not see:**

- Agents an agent finds at run time, through a registry or by discovery.
- Addresses in code or in a prompt: only `a2a.agents` is read.
- Repositories that are not scanned.
- What an agent of the policy without a `repository` calls: the scanner cannot tell which repository is that agent, so it judges the calls as those of a caller outside the policy.
