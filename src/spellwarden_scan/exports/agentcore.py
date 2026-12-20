"""The AWS AgentCore Policy export (1.41.0): a planner that turns SW-GW-006 into Cedar `forbid` policies for one gateway.

AgentCore Policy names each tool exactly (`AgentCore::Action::"<target>___<tool>"`, no wildcard), and the engine cannot know a
gateway's tools, so the export is a program the customer runs: `agentcore/spellwarden_agentcore.py` (`agentcore_planner.TEMPLATE`
with the pack's name, version, build time and, while SW-GW-006 is on, the destructive verbs of `hooks.MCP_VERBS`) reads the tool
list of the gateway, writes one policy per statement and a CloudFormation template, and checks a plan against a later list. The
other files are the permit for every other call (`allow-everything-else.cedar`), the README and `SHA256SUMS`. Checked against
AgentCore Policy as the vendor documents it on `PLATFORM_CHECKED`. Pure: the files are returned as `{path: bytes}`; nothing from
the pack reaches the planner but its name and version, as `ascii()` literals, and the README only through `readme_text`."""
from __future__ import annotations

import hashlib
import re

from spellwarden_scan.exports import README_NAME, coverage, readme_text
from spellwarden_scan.exports.agentcore_planner import TEMPLATE
from spellwarden_scan.exports.hooks import MCP_VERBS
from spellwarden_scan.packs import PackDocument

TARGET = "agentcore-policy"
PLATFORM_CHECKED = "20 December 2026"
PLANNER_NAME = "spellwarden_agentcore.py"
PLANNER_PATH = "agentcore/" + PLANNER_NAME
PERMIT_PATH = "agentcore/allow-everything-else.cedar"
SUMS_NAME = "SHA256SUMS"
GUIDE = "https://spellwarden.ai/docs/export-agentcore-policy?utm_source=export&utm_medium=agentcore-policy&utm_campaign=policy-export"
PERMIT = (b"// Permits every tool call on every gateway the policy engine serves. Deploy it only when the engine holds no permit of its\n"
          b"// own: the forbid policies of this export deny the destructive tools, and without a permit every call is denied.\n"
          b"permit(principal, action, resource is AgentCore::Gateway);\n")
_PLACEHOLDER = re.compile(r"__(PACK|VERSION|BUILT|VERBS)__")


def planner_script(doc: PackDocument, *, built_at: str) -> bytes:
    """The planner with the pack's name and version, the build time and SW-GW-006's verbs, which are empty while the rule is
    off. Every value is written with `ascii()`, an ASCII Python literal; one pass over the template, so a value that holds a
    placeholder (a pack named `__VERBS__`) stays text."""
    values = {
        "__PACK__": ascii(doc.name), "__VERSION__": ascii(doc.version), "__BUILT__": ascii(built_at),
        "__VERBS__": ascii(list(MCP_VERBS) if "SW-GW-006" in doc.enabled() else []),
    }
    return _PLACEHOLDER.sub(lambda match: values[match.group(0)], TEMPLATE).encode("ascii")


_RUN = "python3 -I agentcore/spellwarden_agentcore.py"
INSTALL = [
    "Check the files against SHA256SUMS.",
    f"Read your gateway's tool list with no policy engine attached to the gateway: `{_RUN} fetch --url <your gateway's MCP URL> "
    "--token-env <variable holding a token> --out tools.json`. A gateway with a policy engine lists only the tools the caller may "
    "call, and a forbid hides its tool, so a list read with an engine attached can be short or empty. On later runs, keep plan.json "
    "and pass it with --previous: the planner then stops if tools it saw before are missing and not denied.",
    f"Write the policies: `{_RUN} plan --gateway-arn <gateway ARN> --tools tools.json --first-plan`. From the "
    "second run on, give `--previous <last plan.json>` in place of `--first-plan`: a plan made without the last one does not hold its "
    "denials, and deploying it lifts them. It prints the stack name for this gateway. A plan denies nothing by itself: the policies exist after step 5 and are enforced "
    "after step 6.",
    "Create a policy engine if you have none. If the policy engine is not attached to this gateway yet, attach it now with mode "
    "LOG_ONLY, which blocks nothing: while the mode is LOG_ONLY every tool call succeeds, and AWS only records what the policies "
    "would have decided. An engine attached without a mode enforces at once, and one that holds no permit policy then denies every "
    "call. AWS checks each policy against the tools of the gateways the engine serves, so the engine must serve this gateway before "
    "the policies are created.",
    "Create them: `aws cloudformation deploy --template-file spellwarden-agentcore-out/template.yaml --stack-name <the stack name "
    "plan printed> --parameter-overrides PolicyEngineId=<policy engine id>`. Each gateway has its own stack name and policy names, "
    "so the stacks of two gateways never replace each other. A later plan adds policies and removes old ones, and never changes one in place: if AWS refuses a new policy, CloudFormation takes the deploy back and the denials you had stay. If the policy engine is new and holds no policy that permits calls, "
    "add `AllowEverythingElse=true`, or every tool call is denied. If the engine already has permit policies, leave it out: a "
    "permit for everything would widen what your own permits allow. The permit covers every gateway the policy engine serves, so "
    "add it in one stack only. The template sets AWS's ValidationMode to IGNORE_ALL_FINDINGS because the strict mode refuses every "
    "policy that always denies or always allows, and these do; AWS still checks that each tool exists.",
    "Set the policy engine's mode on the gateway to ENFORCE. Until you do, nothing in this export is enforced. If the engine already "
    "enforces other policies and you want to watch these first, deploy with `EnforcementMode=LOG_ONLY` and read the "
    "LogOnlyDecisionFlips metric; policies in that mode block nothing, so deploy again with `EnforcementMode=ACTIVE` when you have "
    "seen enough. CloudFormation then replaces each policy; if AWS refuses one because an action is not defined, the policies you had "
    "stay and step 7 says what to do. A gateway with more than about 600 denied tools has no room for both sets: delete the stack "
    "first, which lifts no denial, because its policies blocked nothing. The stack's outputs say which mode it is in.",
    "After every change to the gateway's targets, and on a schedule, read the tool list again and run `check --enforced`; run `plan` "
    "and deploy again when it fails. With --enforced it also fails when a tool the plan denies is back in the list. That is what you "
    "see when someone set the gateway's mode to LOG_ONLY or took the policy engine off, and at AWS the permission to update a "
    "gateway is enough to do both. If a deploy fails because an action is not defined, find out why before you lift anything: the "
    "policy engine may not be attached to this gateway, or the tool may be gone. Only when the tool or its whole target was "
    "removed, run `plan` again with `--previous plan.json --forget <action>` or `--forget-target <target name>`. The policies "
    "you have keep denying a removed tool without harm, so this is needed only when a deploy fails.",
]
LIMITS_OFF = "Nothing is enforced: SW-GW-006 is off in this pack."
LIMITS = [
    "AgentCore Policy names each tool exactly; it cannot deny tools by a pattern. The policies cover the tools in the list you gave "
    "the planner. A tool added to the gateway later is not denied until you run the planner again; `check` finds it.",
    "The planner cannot tell a filtered list from a whole one. It stops when the list is empty, or when tools it saw last time are "
    "missing and not denied; a tool hidden from the caller on the first run is not in the plan, so read the first list with no "
    "policy engine attached.",
    "For a target in DEFAULT listing mode the gateway lists the tools it stored when the target was last synchronised. Synchronise "
    "your targets before you read the list.",
    "Only the tools of MCP targets are decided: Lambda, API Gateway, OpenAPI, Smithy and MCP server targets, and AWS's built-in "
    "templates and connectors. HTTP, Runtime and model targets are not in a gateway's tool list, so the planner does not see them, "
    "and the allow-everything-else permit allows them. AgentCore always allows prompts and resources.",
    "While the gateway's policy engine mode is LOG_ONLY, or these policies were deployed with EnforcementMode=LOG_ONLY, every call "
    "succeeds: AWS logs what it would have denied and denies nothing.",
    "`check` compares a plan with a tool list. It does not read your AWS account, so it cannot see whether the policies are "
    "deployed; with --enforced it fails when a tool the plan denies is still listed.",
    "For a target in DYNAMIC listing mode the server decides its tool list at every request. A tool it adds can be called at once "
    "and is not denied until you run the planner again, so run `check` on a schedule, or use DEFAULT listing mode for servers you "
    "do not run yourself.",
    "A tool list you save with your own client must hold every page as the gateway sent it. A list merged by hand can hide a target "
    "the gateway skipped.",
    "`fetch` does not support gateways with AWS IAM (SigV4) inbound authorisation: save the tools/list answers with your own client.",
    f"Checked against AgentCore Policy as documented on {PLATFORM_CHECKED}. A later change at AWS may need a later Spellwarden "
    "engine release.",
]


def _sums(files: dict[str, bytes]) -> bytes:
    return "".join(f"{hashlib.sha256(files[path]).hexdigest()}  {path}\n" for path in sorted(files)).encode("ascii")


def agentcore_files(doc: PackDocument, *, built_at: str) -> dict[str, bytes]:
    """The four files of the export of `doc` to AWS AgentCore Policy, by archive path. The planner is meant to be run, mode 0755
    where the archive can say so; the README runs it with `python3`, which needs no mode."""
    enforced, cannot, not_included = coverage(doc, TARGET)
    limits = ([LIMITS_OFF] if "SW-GW-006" not in doc.enabled() else []) + LIMITS
    readme = readme_text(doc, target=TARGET, mode=None, built_at=built_at, enforced=enforced, cannot_enforce=cannot,
                         not_included=not_included, install=INSTALL, limits=limits, guide=GUIDE)
    files = {PLANNER_PATH: planner_script(doc, built_at=built_at), PERMIT_PATH: PERMIT, README_NAME: readme}
    files[SUMS_NAME] = _sums(files)
    return files


__all__ = ["GUIDE", "INSTALL", "LIMITS", "PERMIT", "PERMIT_PATH", "PLANNER_PATH", "PLATFORM_CHECKED", "SUMS_NAME", "TARGET",
           "agentcore_files", "planner_script"]
