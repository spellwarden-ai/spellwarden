"""The source of `spellwarden_agentcore.py` (1.41.0), the planner the AWS AgentCore Policy export installs, as one string
`agentcore.planner_script` fills in. The engine opens no file, so the planner's source lives here as text; the placeholders
`__PACK__`, `__VERSION__`, `__BUILT__` and `__VERBS__` are replaced in one pass with ASCII Python literals (`ascii()`). The
planner is standard-library Python 3.8 or newer, run as `python3 -I spellwarden_agentcore.py fetch|plan|check`.

It reads a gateway's tool list (`fetch`, or a file the user saved), chooses the tools the pack's SW-GW-006 verb rule matches,
and writes one Cedar `forbid` policy per statement and a CloudFormation template. Text from a list, a plan or the gateway reaches
the terminal only through `ascii()`, cut at 200 characters, and a name the planner cannot write as a Cedar string stops the run."""

TEMPLATE = r'''#!/usr/bin/env python3
"""Spellwarden planner for AWS AgentCore Policy, generated from a Spellwarden policy pack.

Run as `python3 -I spellwarden_agentcore.py fetch|plan|check`. Standard library only, Python 3.8 or newer. `fetch` reads a
gateway's tool list over MCP; `plan` writes Cedar forbid policies and a CloudFormation template that deny the destructive tools
of that list; `check` compares a plan with a list. Exit codes: 0 done, 1 `check` found a destructive tool without a denial,
2 an input it could not read or a limit it reached (the message names the file, the limit and the way out).
"""
import argparse
import binascii
import datetime
import hashlib
import http.client
import json
import os
import re
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

PACK = __PACK__
VERSION = __VERSION__
BUILT = __BUILT__
VERBS = __VERBS__

SCHEMA = 1
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_TOOLS = 100000
MAX_NAME = 1024
STATEMENT_LIMIT = 9500  # of policy_size: AWS took a policy of 10,388 and refused one of 10,535 (20 December 2026)
ACTION_SIZE = 123
MAX_POLICIES = 1000
TOTAL_LIMIT = 190000  # of policy_size over a gateway's policies: AWS took 191,786 and refused 201,880, its 200 KB
MAX_STACK_POLICIES = 498  # CloudFormation takes 500 resources in a template: these, the placeholder and the permit
MAX_DIRECT_TEMPLATE = 51200
MAX_PAGES = 1000
REQUEST_SECONDS = 30
FETCH_SECONDS = 900
LOOPBACK = ("127.0.0.1", "localhost", "::1")
ARN = re.compile(r"arn:aws[a-z-]*:bedrock-agentcore:[a-z0-9-]+:[0-9]{12}:gateway/[A-Za-z0-9_-]+")
ENGINE_ID = r"^[A-Za-z][A-Za-z0-9_]*-[a-z0-9_]{10}$"
DYNAMIC = "{{"  # starts a dynamic reference of CloudFormation, such as {{resolve:ssm:name}}, anywhere in a template
NEWER_VERSION = "2026-07-28"
OLDER_VERSION = "2025-11-25"
META_VERSION = "io.modelcontextprotocol/protocolVersion"
META_CLIENT = "io.modelcontextprotocol/clientInfo"
META_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
CLIENT = {"name": "spellwarden-agentcore-planner", "version": "1"}
NOT_YET = ("Nothing is denied yet. Deploy the template, then set the policy engine's mode on the gateway to ENFORCE "
           "(README steps 4 to 6).")
NOT_DEPLOYED = ("This plan is not deployed yet. If the last plan is deployed and enforced, its denials stay in force until you deploy this "
                "template (README step 5).")
RESTORE = ("Restore the last good plan.json. If there is none, read the list with no policy engine attached and run `plan` with --first-plan "
           "and another --out.")
COMPARED = "This compares the plan with the list you gave. It does not read your AWS account."


class Refusal(Exception):
    """An input the planner cannot read or a limit it reached: printed, exit 2, nothing written."""


def shown(value, cut=200):
    """Text from a list, a plan or the gateway, as an ASCII Python literal cut at `cut` characters: never raw to a terminal."""
    return ascii(str(value))[:cut]


def verb_matches(name):
    """The rule of `mcp_verb` on a gateway tool name `<target>___<tool>`: the tool part, lower-cased, starts with a verb or
    holds one as a word separated by `_` or `-`. A name without `___` is taken whole."""
    tool = name.split("___", 1)[1] if "___" in name else name
    tool = tool.lower()
    words = [word for word in re.split(r"[_-]+", tool) if word]
    return any(tool.startswith(verb) or verb in words for verb in VERBS)


def check_name(name, where):
    if not isinstance(name, str) or not name:
        raise Refusal("%s holds a tool without a name that is a text. Fix the file or read the list again." % where)
    if len(name) > MAX_NAME:
        raise Refusal("%s holds a tool name of %d characters, over the limit of %d: %s. The planner cannot write it and will "
                      "not skip it; rename the tool." % (where, len(name), MAX_NAME, shown(name)))
    if any(not 32 <= ord(char) < 127 for char in name):
        raise Refusal("%s holds a tool name with a control, format or non-ASCII character: %s. The planner cannot write it and "
                      "will not skip it; rename the tool." % (where, shown(name)))
    if DYNAMIC in name:
        raise Refusal("%s holds a tool name with two opening braces, which CloudFormation replaces with a value of your account when "
                      "the template is deployed: %s. The planner cannot write it and will not skip it; rename the tool." % (where, shown(name)))
    return name


def plain(text):
    """Text of the pack for the template: no two opening braces side by side, and `?` for a character YAML does not read as JSON
    writes it (above U+FFFF, a control character)."""
    text = re.sub("[^\x20-\x7e\xa0-\ud7ff\ue000-\ufffd]", "?", text)
    return re.sub(r"\{(?=\{)", "{ ", text)


def once(pairs):
    """The members of a JSON object, refused when one is given twice: readers differ on which of the two counts."""
    members = dict(pairs)
    if len(members) != len(pairs):
        seen = set()
        for key, _value in pairs:
            if key in seen:
                raise Refusal("A JSON object holds the member %s twice, so it can be read in two ways. Save the answer as the gateway "
                              "sent it, or read the list again." % shown(key))
            seen.add(key)
    return members


def check_names(values, where):
    if not isinstance(values, list):
        raise Refusal("%s does not hold a list of tool names where it should. Run `plan` again without it." % where)
    return [check_name(value, where) for value in values]


def read_json(path, what):
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_FILE_BYTES + 1)
    except OSError as error:
        raise Refusal("%s %s could not be read: %s." % (what, shown(path), shown(error.strerror or error)))
    if len(data) > MAX_FILE_BYTES:
        raise Refusal("%s %s is over the limit of 64 MiB. Split the gateway's targets across gateways." % (what, shown(path)))
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=once)
    except (ValueError, UnicodeDecodeError) as error:
        raise Refusal("%s %s is not JSON: %s." % (what, shown(path), shown(error)))


def pages_of(document, where):
    """The pages of a tools file: what `fetch` writes, one whole `tools/list` answer, or an array of answers."""
    items = document if isinstance(document, list) else [document]
    pages = []
    for item in items:
        if not isinstance(item, dict):
            raise Refusal("%s holds a page that is not a JSON object. Save every page as the gateway sent it." % where)
        pages.append(item)
    if not pages:
        raise Refusal("%s holds no page. Save every page as the gateway sent it." % where)
    return pages


def read_tools(path):
    """`(names, pages)` of a tools file, after every refusal that applies to a list: a page that is an error, a skipped target, a
    `nextCursor` left on the last page, a tool without a name, a name the planner cannot write, more tools than the limit."""
    pages = pages_of(read_json(path, "The tools file"), "The tools file " + shown(path))
    names = []
    for index, page in enumerate(pages):
        last = index == len(pages) - 1
        refuse_page(page, "page %d of %s" % (index + 1, shown(path)))
        result = page.get("result", page)
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            raise Refusal("page %d of %s has no tools list. Save the answer to tools/list, or use `fetch`." % (index + 1, shown(path)))
        if last and result.get("nextCursor") is not None:
            raise Refusal("The last page of %s still has a nextCursor, so pages are missing. Save every page as the gateway sent "
                          "it, or use `fetch`." % shown(path))
        for tool in result["tools"]:
            names.append(check_name(tool.get("name") if isinstance(tool, dict) else None, "The tools file " + shown(path)))
        if len(names) > MAX_TOOLS:
            raise Refusal("The tools file %s holds more than %d tools, AgentCore's default quota. Split the gateway's targets "
                          "across gateways." % (shown(path), MAX_TOOLS))
    return names, pages


def refuse_page(page, where):
    """An error answer, or a page from which the gateway skipped a target, is never read as a list."""
    if page.get("error") is not None:
        error = page["error"]
        detail = shown(json.dumps(error, sort_keys=True)) if isinstance(error, dict) else shown(error)
        raise Refusal("%s is an error from the gateway: %s. Fix the cause and read the list again." % (where, detail))
    if "result" in page and ("tools" in page or "nextCursor" in page):
        raise Refusal("%s holds a result and a list beside it, so it can be read in two ways. Save the answer as the gateway sent it." % where)
    result = page.get("result", page)
    meta = result.get("_meta") if isinstance(result, dict) else None
    skipped = meta.get("skippedTargets") if isinstance(meta, dict) else None
    if skipped:
        parts = []
        for target in skipped if isinstance(skipped, list) else [skipped]:
            if isinstance(target, dict):
                name = next((target[key] for key in ("targetName", "name", "targetId") if target.get(key)), "a target without a name")
                parts.append("%s (%s: %s)" % (shown(name, 80), shown(target.get("reason"), 80), shown(target.get("message"), 200)))
            else:
                parts.append(shown(target, 200))
        raise Refusal("The gateway skipped %d targets while listing: %s. Their tools are not in this list, but the gateway still "
                      "calls them. Fix or remove these targets and read the list again." % (len(parts), ", ".join(parts)[:2000]))


def gateway_hash(arn):
    return hashlib.sha256(arn.encode("ascii")).hexdigest()[:16]


def stack_name(arn):
    return "spellwarden-agentcore-" + gateway_hash(arn)


def policy_key(statement):
    """The part of a policy's names that comes from its text: a policy is never changed in place. AWS refuses any change to a policy
    that names a tool the gateway no longer has, and then cannot undo the failed change either, which leaves the stack stuck (seen on
    20 December 2026). Another text is another policy: CloudFormation creates it first and deletes the old one only after that. 23
    digits are what AWS's 48 characters for a name leave beside the enforcement mode; tool names come from the servers behind the
    gateway, so two texts with one key are refused (plan_command) and never written."""
    return "P" + hashlib.sha256(statement.encode("ascii")).hexdigest()[:23]


def policy_name(arn, statement):
    return "SwGw006" + gateway_hash(arn) + policy_key(statement)


def permit_name(arn):
    return "SwAllowRest" + gateway_hash(arn)


def cedar_string(text):
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def forbid_statement(arn, actions):
    """The documented list form, or `action ==` for a single action."""
    target = "AgentCore::Action::"
    if len(actions) == 1:
        scope = "action == " + target + cedar_string(actions[0])
    else:
        scope = "action in [" + ", ".join(target + cedar_string(action) for action in actions) + "]"
    return "forbid(principal, %s, resource == AgentCore::Gateway::%s);" % (scope, cedar_string(arn))


def action_size(action):
    """What one action adds to a policy's size as AWS counts it against its 10 KB: 123 bytes and the name, measured on AgentCore
    Policy on 20 December 2026. The text of the policy, where an action takes 25 characters and its name, is not what AWS counts."""
    return ACTION_SIZE + len(json.dumps(cedar_string(action))) - 6


def policy_size(arn, actions):
    return len(arn) + sum(action_size(action) for action in actions)


def too_large(denials, policies, size):
    return ("%d denials need %s and %d bytes as AWS counts them (%d for each tool and its name), over what one gateway takes (%d policies "
            "or %d bytes). Split the gateway's targets across gateways." % (denials, policies, size, ACTION_SIZE, MAX_POLICIES, TOTAL_LIMIT))


def pack_statements(arn, denied, previous):
    """Statements (lists of actions): one of the previous plan stays as it was, less the actions lifted from it; the actions no
    statement holds go into new ones in sorted order, never into one that may name a tool the gateway no longer has. A statement AWS
    cannot have taken, which only a plan changed by hand holds, is packed afresh."""
    statements = [group for group in (sorted(action for action in group if action in denied) for group in previous)
                  if group and policy_size(arn, group) <= STATEMENT_LIMIT]
    placed = set(action for group in statements for action in group)
    size = None
    for action in sorted(denied - placed):
        if size is None or size + action_size(action) > STATEMENT_LIMIT:
            statements.append([])
            size = policy_size(arn, [])
        statements[-1].append(action)
        size += action_size(action)
    return statements


def load_plan(path, arn):
    """A previous plan or the plan `check` reads, refused unless it is whole, for this gateway and consistent."""
    plan = read_json(path, "The plan")
    where = "The plan " + shown(path)
    if not isinstance(plan, dict) or plan.get("schema") != SCHEMA:
        raise Refusal("%s is not a plan of this planner. %s" % (where, RESTORE))
    plan_arn = plan.get("gateway_arn")
    if not isinstance(plan_arn, str) or ARN.fullmatch(plan_arn) is None:
        raise Refusal("%s holds a gateway_arn that is not a gateway ARN: %s." % (where, shown(plan_arn)))
    if arn is not None and plan_arn != arn:
        raise Refusal("%s is for the gateway %s, and this run is for %s. Use the plan of the same gateway." % (where, shown(plan_arn), shown(arn)))
    for key in ("denied", "tools_seen", "statements"):
        if key not in plan:
            raise Refusal("%s has no %s, so it is not a plan this planner wrote. %s" % (where, key, RESTORE))
    denied = check_names(plan["denied"], where)
    seen = check_names(plan["tools_seen"], where)
    forgotten = check_names(plan.get("forgotten", []), where)
    removed = check_names(plan.get("accepted_removed", []), where)
    groups = plan["statements"]
    if not isinstance(groups, list) or any(not isinstance(group, list) for group in groups):
        raise Refusal("%s holds statements that are not a list of lists. %s" % (where, RESTORE))
    flat = [check_name(action, where) for group in groups for action in group]
    if sorted(flat) != sorted(denied) or len(set(flat)) != len(flat):
        raise Refusal("%s holds statements that do not hold exactly the actions of denied, each once. A plan file is never "
                      "edited by hand. %s" % (where, RESTORE))
    return {"arn": plan_arn, "denied": set(denied), "seen": set(seen), "statements": groups, "forgotten": set(forgotten),
            "removed": set(removed), "allow_empty": plan.get("allow_empty") is True}


def lost_tools(previous, names, denied, forgotten):
    """The tools the plan `previous` read that are missing from `names`, not denied and not named by the user: a forgotten
    action is never counted as lost."""
    return sorted(previous["seen"] - set(names) - set(denied) - set(forgotten) - previous["removed"])


def describe_lost(lost):
    return "%d tools: %s" % (len(lost), ", ".join(shown(name, 120) for name in lost[:20]) + (", ..." if len(lost) > 20 else ""))


def template_document(arn, groups):
    """The CloudFormation template, as data: one policy per statement and, under a condition, the permit."""
    resources = {"SpellwardenPlan": {"Type": "AWS::CloudFormation::WaitConditionHandle"}}
    denied = 0
    for group in groups:
        denied += len(group)
        statement = forbid_statement(arn, group)
        resources["SwGw006" + policy_key(statement)] = {"Type": "AWS::BedrockAgentCore::Policy", "Properties": {
            "Name": {"Fn::If": ["LogOnly", policy_name(arn, statement) + "L", policy_name(arn, statement)]},
            "Description": "Spellwarden: deny destructive tools (SW-GW-006)", "PolicyEngineId": {"Ref": "PolicyEngineId"},
            "EnforcementMode": {"Ref": "EnforcementMode"}, "ValidationMode": "IGNORE_ALL_FINDINGS",
            "Definition": {"Cedar": {"Statement": statement}}}}
    resources["SwAllowRest"] = {"Type": "AWS::BedrockAgentCore::Policy", "Condition": "AllowEverythingElseOn", "Properties": {
        "Name": permit_name(arn), "Description": "Spellwarden: allow every other tool call", "PolicyEngineId": {"Ref": "PolicyEngineId"},
        "EnforcementMode": {"Ref": "EnforcementMode"}, "ValidationMode": "IGNORE_ALL_FINDINGS",
        "Definition": {"Cedar": {"Statement": "permit(principal, action, resource is AgentCore::Gateway);"}}}}
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Description": "Spellwarden AgentCore Policy denials for one gateway (SW-GW-006)",
        "Parameters": {
            "PolicyEngineId": {"Type": "String", "AllowedPattern": ENGINE_ID},
            "EnforcementMode": {"Type": "String", "Default": "ACTIVE", "AllowedValues": ["ACTIVE", "LOG_ONLY"]},
            "AllowEverythingElse": {"Type": "String", "Default": "false", "AllowedValues": ["false", "true"], "Description": (
                "Off by default, because a permit for everything widens what your own permit policies allow. It covers every gateway "
                "the policy engine serves. Set it to true, in one stack only, when the engine holds no permit policy.")},
        },
        "Conditions": {"AllowEverythingElseOn": {"Fn::Equals": [{"Ref": "AllowEverythingElse"}, "true"]},
                       "LogOnly": {"Fn::Equals": [{"Ref": "EnforcementMode"}, "LOG_ONLY"]}},
        "Resources": resources,
        "Outputs": {
            "Pack": {"Value": plain(PACK)[:1000]},
            "PackVersion": {"Value": plain(VERSION)},
            "DeniedTools": {"Value": str(denied)},
            "EnforcementMode": {"Value": {"Ref": "EnforcementMode"}},
            "Enforcing": {"Value": {"Fn::If": ["LogOnly", "no: these policies are in LOG_ONLY mode and block nothing",
                                               "only while the gateway's policy engine mode is ENFORCE"]}},
        },
    }


def dump(document):
    return json.dumps(document, ensure_ascii=True, sort_keys=True, indent=2) + "\n"


def keep_last_plan(out, previous):
    """A plan.json in the output folder holds denials a new plan would drop without a word, unless it is the plan given with
    --previous: refuse to write over any other."""
    path = os.path.join(out, "plan.json")
    if not os.path.lexists(path):
        return
    if previous:
        try:
            with open(path, "rb") as held, open(previous, "rb") as given:
                if held.read(MAX_FILE_BYTES + 1) == given.read(MAX_FILE_BYTES + 1):
                    return
        except OSError:
            pass
    raise Refusal("The output folder already holds the plan %s, and this run was not given it with --previous. Writing over it could lift "
                  "its denials. Run again with --previous and that file." % shown(path))


def write_files(files):
    """Write every `(path, text)` beside its place first and move them there when all are written, so a full disk leaves the last
    plan as it was. The first files are new ones under a random name: no file or link of the folder is written through."""
    suffix = ".%s.new" % binascii.hexlify(os.urandom(8)).decode("ascii")
    made = []
    try:
        for path, text in files:
            with open(path + suffix, "x", encoding="ascii", newline="\n") as handle:
                made.append(path + suffix)
                handle.write(text)
        for path, _text in files:
            os.replace(path + suffix, path)
    finally:
        for path in made:
            if os.path.lexists(path):
                os.remove(path)


def plan_command(args):
    arn = args.gateway_arn
    if ARN.fullmatch(arn) is None:
        raise Refusal("--gateway-arn %s is not a gateway ARN (arn:aws:bedrock-agentcore:<region>:<account>:gateway/<id>)." % shown(arn))
    if bool(args.previous) == bool(args.first_plan):
        raise Refusal("Give --previous and the last plan.json of this gateway, or --first-plan when there has never been one. A plan made "
                      "without the last one does not hold its denials, and deploying it lifts them.")
    names, _pages = read_tools(args.tools)
    previous = load_plan(args.previous, arn) if args.previous else None
    forget = check_names(args.forget or [], "--forget")
    forget_targets = check_names(args.forget_target or [], "--forget-target")
    notes = []
    if not VERBS:
        if previous is not None and previous["denied"] and not args.lift_all:
            raise Refusal("SW-GW-006 is off in this pack, and the last plan denies %d tools. A plan from this pack removes those "
                          "denials when it is deployed. Run again with --lift-all if that is what you want." % len(previous["denied"]))
        denied, groups, lost, forgotten = [], [], [], []
        notes.append("Nothing to deny: SW-GW-006 is off in this pack.")
    else:
        if not names and not args.allow_empty:
            raise Refusal("The tool list is empty. A gateway with a policy engine attached lists only the tools the caller may call; "
                          "read the list with no policy engine attached. If the gateway really has no tool, run again with --allow-empty.")
        matched = set(name for name in names if verb_matches(name))
        kept = set()
        forgotten_set = set(forget)
        if previous is not None:
            for action in previous["denied"]:
                if any(action.startswith(target + "___") for target in forget_targets):
                    forgotten_set.add(action)
            kept = previous["denied"] - forgotten_set
        denied_set = matched | kept
        for action in sorted(forgotten_set & matched):
            notes.append("%s is in the list and matches the verb rule, so it is denied again." % shown(action, 120))
        lost = lost_tools(previous, names, denied_set, forgotten_set) if previous is not None else []
        if lost and not args.accept_removed:
            raise Refusal("These tools were in the last list and are not in this one, and no policy denies them. The list may be "
                          "filtered by a policy engine, or the tools were removed. Read the list with no policy engine attached, or "
                          "run again with --accept-removed if they were removed. %s." % describe_lost(lost))
        denied = sorted(denied_set)
        least = policy_size(arn, denied)
        if least > TOTAL_LIMIT:  # before the packing, whose time grows with the square of the number of denials
            raise Refusal(too_large(len(denied), "at least 1 policy", least))
        last = previous["statements"] if previous else []
        groups = pack_statements(arn, denied_set, last)
        forgotten = sorted(forgotten_set)
    texts = [forbid_statement(arn, group) for group in groups]
    if len(set(policy_key(text) for text in texts)) != len(texts):
        raise Refusal("Two policies of this plan would carry one name, so one of them would be lost. Nothing was written.")
    size = sum(policy_size(arn, group) for group in groups)
    if len(texts) > MAX_POLICIES or size > TOTAL_LIMIT:
        raise Refusal(too_large(len(denied), "%d policies" % len(texts), size))
    if len(texts) > MAX_STACK_POLICIES:
        raise Refusal("%d policies are more than one CloudFormation template holds beside the two resources every plan has (%d). Many "
                      "small changes added up: read the list with no policy engine attached and run `plan` with --first-plan and another "
                      "--out, which packs the denials afresh." % (len(texts), MAX_STACK_POLICIES))
    replaced = sum(policy_size(arn, group) for group in (previous["statements"] if previous else []) if sorted(group) not in groups)
    if size + replaced > TOTAL_LIMIT:
        notes.append("Old and new policies exist side by side while this is deployed: %d bytes as AWS counts them, over the %d one gateway "
                     "takes. AWS may refuse the deploy and take it back, and the denials you had stay. Lift fewer tools at a time." % (
                         size + replaced, TOTAL_LIMIT))
    plan = {
        "schema": SCHEMA, "pack": PACK, "version": VERSION, "built": BUILT, "gateway_arn": arn, "stack_name": stack_name(arn),
        "denied": denied, "tools_seen": sorted(set(names)),
        "tools_sha256": hashlib.sha256(json.dumps(sorted(set(names)), ensure_ascii=True, separators=(",", ":")).encode("ascii")).hexdigest(),
        "tools_read": len(names), "allow_empty": bool(args.allow_empty), "accepted_removed": lost if args.accept_removed else [],
        "statements": groups, "forgotten": forgotten, "lift_all": bool(args.lift_all and not VERBS),
        "planned_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    out = args.out
    template = dump(template_document(arn, groups))
    if DYNAMIC in template:
        raise Refusal("The template would hold two opening braces, which CloudFormation replaces with a value of your account. Nothing was written.")
    keep_last_plan(out, args.previous)
    try:
        os.makedirs(os.path.join(out, "policies"), exist_ok=True)
        wanted = dict((policy_name(arn, text) + ".cedar", text + "\n") for text in texts)
        write_files([(os.path.join(out, "policies", file_name), text) for file_name, text in wanted.items()]
                    + [(os.path.join(out, "template.yaml"), template), (os.path.join(out, "plan.json"), dump(plan))])
        for stale in os.listdir(os.path.join(out, "policies")):
            if re.fullmatch(r"SwGw006[0-9a-f]{16}P[0-9a-f]{23}\.cedar", stale) and stale not in wanted:
                os.remove(os.path.join(out, "policies", stale))
    except OSError as error:
        raise Refusal("The output folder %s could not be written: %s." % (shown(out), shown(error.strerror or error)))
    for action in denied:
        print("deny %s" % shown(action, 300))
    for note in notes:
        print(note)
    print("%d tools read, %d denied, %d policies written to %s." % (len(names), len(denied), len(texts), shown(os.path.join(out, "policies"))))
    print("Stack name: %s" % stack_name(arn))
    if len(template) > MAX_DIRECT_TEMPLATE:
        print("The template is %d bytes. CloudFormation takes at most %d bytes directly: add `--s3-bucket <a bucket of yours>` to the "
              "deploy command of README step 5." % (len(template), MAX_DIRECT_TEMPLATE))
    if previous is None:
        print("This is a first plan: if an earlier plan was deployed to this stack, deploying this one lifts every denial it does not "
              "hold. Keep plan.json for the next run.")
    print(NOT_YET if previous is None else NOT_DEPLOYED)
    return 0


def check_command(args):
    plan = load_plan(args.plan, None)
    names, _pages = read_tools(args.tools)
    if not names and VERBS and not (plan["allow_empty"] and not plan["seen"] and not plan["denied"]):
        raise Refusal("The tool list is empty. A gateway with a policy engine attached lists only the tools the caller may call; "
                      "read the list with no policy engine attached.")
    lost = lost_tools(plan, names, plan["denied"], plan["forgotten"])
    if lost:
        raise Refusal("These tools were in the plan's list and are not in this one, and the plan does not deny them. %s. Read the "
                      "list with no policy engine attached, or run `plan` again with --accept-removed." % describe_lost(lost))
    missing = sorted(set(name for name in names if verb_matches(name) and name not in plan["denied"]))
    listed = sorted(set(name for name in names if name in plan["denied"]))
    status = 0
    if missing:
        status = 1
        print("%d destructive tools are in the list and the plan does not deny them. Run `plan` again and deploy it:" % len(missing))
        for name in missing:
            print("missing %s" % shown(name, 300))
    else:
        print("Every destructive tool in the list is denied by the plan." if VERBS else "Nothing to check: SW-GW-006 is off in this pack.")
    if listed:
        print("%d tools this plan denies are in the list, so the gateway was not enforcing these policies when the list was read: %s"
              % (len(listed), ", ".join(shown(name, 120) for name in listed[:20])))
        if args.enforced:
            status = 1
    else:
        print("No tool this plan denies is in the list.")
    if status == 0:
        print(COMPARED)
    return status


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """The standard library copies the Authorization header to the address of a redirect, another host included: refuse."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def check_url(url):
    """The parts of a URL the token may be sent to."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError as error:
        raise Refusal("--url %s is not a URL: %s. No request was sent." % (shown(url), shown(error)))
    if parts.scheme == "https" and parts.hostname:
        pass
    elif parts.scheme == "http" and parts.hostname in LOOPBACK:
        pass
    else:
        raise Refusal("--url %s must be an https:// address (plain http:// is taken only for 127.0.0.1, localhost and [::1]). "
                      "No request was sent." % shown(url))
    if parts.username or parts.password:
        raise Refusal("--url %s holds a user name or a password. Give the token in the environment variable named by --token-env. "
                      "No request was sent." % shown(url))
    return parts


def read_limited(response):
    data = bytearray()
    deadline = time.monotonic() + REQUEST_SECONDS
    while True:
        if time.monotonic() > deadline:
            raise Refusal("The gateway did not finish its answer within %d seconds." % REQUEST_SECONDS)
        chunk = response.read1(65536)  # what one read of the socket gives, so a slow answer meets the deadline
        if not chunk:
            return bytes(data)
        data.extend(chunk)
        if len(data) > MAX_FILE_BYTES:
            raise Refusal("An answer from the gateway is over the limit of 64 MiB. Split the gateway's targets across gateways.")


def message_of(body, content_type, request_id):
    """The JSON-RPC message of an answer, from plain JSON or from an event stream."""
    text = body.decode("utf-8", "replace")
    if "text/event-stream" in (content_type or ""):
        found = None
        # a line of an event stream ends at CR LF, LF or CR only, not at the other characters `splitlines` takes
        for event in re.sub(r"\r\n?", "\n", text).split("\n\n"):
            data = "\n".join(line[5:].lstrip(" ") for line in event.split("\n") if line.startswith("data:"))
            if not data:
                continue
            try:
                message = json.loads(data, object_pairs_hook=once)
            except ValueError:
                continue
            if isinstance(message, dict) and message.get("id") == request_id:
                return message
            found = found or (message if isinstance(message, dict) and ("result" in message or "error" in message) else None)
        if found is None:
            raise Refusal("The gateway's event stream held no answer to the request.")
        return found
    try:
        message = json.loads(text, object_pairs_hook=once)
    except ValueError:
        raise Refusal("The gateway's answer is not JSON: %s." % shown(text, 120))
    if not isinstance(message, dict):
        raise Refusal("The gateway's answer is not a JSON-RPC message.")
    return message


def within(seconds, work):
    """What `work()` gives, or a refusal after `seconds`: a server that sends its head a byte at a time meets no time limit of a
    socket. The request left behind ends with the program."""
    box = []

    def run():
        try:
            box.append((True, work()))
        except BaseException as error:  # handed to the caller below
            box.append((False, error))

    thread = threading.Thread(target=run)
    thread.daemon = True
    thread.start()
    thread.join(seconds)
    if not box:
        raise Refusal("The gateway did not finish its answer within %d seconds." % seconds)
    done, value = box[0]
    if not done:
        raise value
    return value


class Gateway(object):
    def __init__(self, url, token):
        self.url = url
        self.token = token
        # a plain http:// request to this machine would hand the token to a proxy of the environment; https:// goes through it encrypted
        direct = [urllib.request.ProxyHandler({})] if check_url(url).scheme == "http" else []
        self.opener = urllib.request.build_opener(NoRedirect, *direct)
        self.headers = {}
        self.counter = 0
        self.started = time.monotonic()

    def post(self, payload, extra, expect_answer=True):
        """`(status, headers, message)`. An HTTP error comes back as `(status, headers, None)` for the caller to judge."""
        left = FETCH_SECONDS - (time.monotonic() - self.started)
        if left <= 0:
            raise Refusal("The gateway's list was not read to its end within %d seconds. Save the tools/list answers with your own "
                          "client, or split the gateway's targets across gateways." % FETCH_SECONDS)
        self.counter += 1
        return within(min(REQUEST_SECONDS, left), lambda: self.send(payload, extra, expect_answer))

    def send(self, payload, extra, expect_answer):
        body = json.dumps(payload).encode("utf-8")
        headers = {"Authorization": "Bearer " + self.token, "Content-Type": "application/json",
                   "Accept": "application/json, text/event-stream"}
        headers.update(self.headers)
        headers.update(extra)
        request = urllib.request.Request(self.url, data=body, headers=headers, method="POST")
        try:
            with self.opener.open(request, timeout=REQUEST_SECONDS) as response:
                data = read_limited(response)
                if not expect_answer or not data.strip():
                    return response.status, response.headers, None
                return response.status, response.headers, message_of(data, response.headers.get("Content-Type"), payload.get("id"))
        except urllib.error.HTTPError as error:
            status = error.code
            if 300 <= status < 400:
                raise Refusal("The gateway answered with HTTP %d, a redirect. No redirect is followed, so the token cannot reach "
                              "another host. Use the gateway's own MCP URL." % status)
            if status in (401, 403):
                raise Refusal("The gateway refused the token with HTTP %d. Check the token and its scope; gateways with AWS IAM "
                              "inbound authorisation are not supported by `fetch`, save the tools/list answers with your own client." % status)
            return status, error.headers, None
        except urllib.error.URLError as error:
            if isinstance(getattr(error, "reason", None), socket.timeout):
                raise Refusal("The gateway did not answer within %d seconds." % REQUEST_SECONDS)
            raise Refusal("The gateway could not be reached: %s." % shown(getattr(error, "reason", error)))
        except socket.timeout:
            raise Refusal("The gateway did not answer within %d seconds." % REQUEST_SECONDS)
        except (OSError, ValueError, http.client.HTTPException) as error:
            raise Refusal("The request to the gateway failed: %s." % shown(error))

    def request(self, method, params, extra):
        payload = {"jsonrpc": "2.0", "id": self.counter + 1, "method": method, "params": params}
        return self.post(payload, extra)


def add_page(pages, message, counted):
    """Add the tool names of one answer to `pages` and give `(cursor or None, tools so far)`. Only the names are kept."""
    refuse_page(message, "page %d of the list" % (len(pages) + 1))
    result = message.get("result")
    if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
        raise Refusal("The gateway's answer to tools/list has no tools list.")
    counted += len(result["tools"])
    if counted > MAX_TOOLS:
        raise Refusal("The gateway lists more than %d tools. Split the gateway's targets across gateways." % MAX_TOOLS)
    pages.append([check_name(tool.get("name") if isinstance(tool, dict) else None, "The gateway's list") for tool in result["tools"]])
    cursor = result.get("nextCursor")  # an empty text is a cursor like any other; only its absence ends the list
    if cursor is not None and not isinstance(cursor, str):
        raise Refusal("The gateway's answer to tools/list has a nextCursor that is not a text: %s." % shown(cursor))
    return cursor, counted


def walk_pages(gateway, params, extra, first=None):
    """The tool names of every page of tools/list, following nextCursor to the end, through pages with no tool. `first` is the answer
    read already, if any."""
    pages = []
    cursor, counted = add_page(pages, first, 0) if first is not None else (None, 0)
    while cursor is not None or not pages:
        if len(pages) >= MAX_PAGES:
            raise Refusal("The gateway's list has more than %d pages. Split the gateway's targets across gateways." % MAX_PAGES)
        status, _headers, message = gateway.request("tools/list", params if cursor is None else dict(params, cursor=cursor), extra)
        if message is None:
            raise Refusal("The gateway answered tools/list with HTTP %d and no answer." % status)
        cursor, counted = add_page(pages, message, counted)
    return pages


def fetch_pages(url, token):
    gateway = Gateway(url, token)
    newer = {"_meta": {META_VERSION: NEWER_VERSION, META_CLIENT: CLIENT, META_CAPABILITIES: {}}}
    extra = {"MCP-Protocol-Version": NEWER_VERSION, "Mcp-Method": "tools/list"}
    status, _headers, message = gateway.request("tools/list", dict(newer), extra)
    if message is not None and message.get("error") is None:
        return walk_pages(gateway, newer, extra, message)
    if message is None and status != 400:
        raise Refusal("The gateway answered with HTTP %d and no answer to tools/list. Check the URL." % status)
    # The gateway refused the form of 2026-07-28 (HTTP 400, or an error answer): the older form, with initialize.
    status, headers, message = gateway.request(
        "initialize", {"protocolVersion": OLDER_VERSION, "capabilities": {}, "clientInfo": CLIENT}, {})
    if message is None or message.get("error") is not None:
        raise Refusal("The gateway refused both protocol forms of MCP (HTTP %d). Save the tools/list answers with your own client." % status)
    result = message.get("result") if isinstance(message.get("result"), dict) else {}
    version = result.get("protocolVersion") if isinstance(result.get("protocolVersion"), str) else OLDER_VERSION
    gateway.headers = {"MCP-Protocol-Version": version}
    if headers.get("Mcp-Session-Id"):
        gateway.headers["Mcp-Session-Id"] = headers.get("Mcp-Session-Id")
    gateway.post({"jsonrpc": "2.0", "method": "notifications/initialized"}, {}, expect_answer=False)
    return walk_pages(gateway, {}, {})


def fetch_command(args):
    check_url(args.url)
    token = os.environ.get(args.token_env)
    if not token:
        raise Refusal("The environment variable %s is empty or not set. Put a token for the gateway in it; it is never printed or written." % shown(args.token_env))
    if any(not 32 < ord(char) < 127 for char in token):
        raise Refusal("The token in %s holds a line break, a space or a character that is not ASCII. Put the token alone in the "
                      "variable." % shown(args.token_env))
    pages = fetch_pages(args.url, token)
    names = [name for page in pages for name in page]
    try:
        with open(args.out, "w", encoding="ascii", newline="\n") as handle:
            handle.write(dump({"tools": [{"name": name} for name in names]}))
    except OSError as error:
        raise Refusal("The output file %s could not be written: %s." % (shown(args.out), shown(error.strerror or error)))
    print("%d tools read from %d pages and written to %s." % (len(names), len(pages), shown(args.out)))
    return 0


def parser():
    top = argparse.ArgumentParser(prog="spellwarden_agentcore.py", description="Spellwarden planner for AWS AgentCore Policy, pack %s %s." % (
        ascii(PACK).replace("%(", "% ("), ascii(VERSION).replace("%(", "% (")))
    commands = top.add_subparsers(dest="command", required=True)
    fetch = commands.add_parser("fetch", help="read a gateway's tool list over MCP")
    fetch.add_argument("--url", required=True, help="the MCP URL of the gateway")
    fetch.add_argument("--token-env", required=True, help="the name of the environment variable that holds a token for the gateway")
    fetch.add_argument("--out", required=True, help="the file to write the tool list to")
    plan = commands.add_parser("plan", help="write the policies and the template that deny the destructive tools")
    plan.add_argument("--gateway-arn", required=True, help="the ARN of the gateway the policies are for")
    plan.add_argument("--tools", required=True, help="the tool list `fetch` wrote, or the tools/list answers your own client saved")
    plan.add_argument("--previous", help="the last plan.json of this gateway: its denials are kept. Needed from the second plan on")
    plan.add_argument("--first-plan", action="store_true", help="there is no earlier plan. Deploying this one over an earlier one "
                      "lifts every denial it does not hold")
    plan.add_argument("--out", default="spellwarden-agentcore-out", help="the folder to write to (default: %(default)s)")
    plan.add_argument("--allow-empty", action="store_true", help="accept a tool list that is empty")
    plan.add_argument("--accept-removed", action="store_true", help="accept that tools of the last plan are gone from the list. "
                      "The denials of the last plan stay")
    plan.add_argument("--forget", action="append", metavar="ACTION", help="LIFTS A DENIAL: leave out the denial of this tool, unless "
                      "the list still holds it and the verb rule matches it. Repeatable")
    plan.add_argument("--forget-target", action="append", metavar="TARGET", help="LIFTS DENIALS: the same for every tool of this "
                      "target. Repeatable")
    plan.add_argument("--lift-all", action="store_true", help="LIFTS EVERY DENIAL of the last plan, and works only with a pack in "
                      "which SW-GW-006 is off")
    check = commands.add_parser("check", help="compare a plan with a tool list")
    check.add_argument("--plan", required=True, help="the plan.json to compare")
    check.add_argument("--tools", required=True, help="a tool list read now")
    check.add_argument("--enforced", action="store_true", help="also fail when a tool the plan denies is in the list")
    return top


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        return {"fetch": fetch_command, "plan": plan_command, "check": check_command}[args.command](args)
    except Refusal as refusal:
        print("error: %s" % refusal, file=sys.stderr)
    except RecursionError:
        print("error: An input is nested too deeply to read. Read the tool list again.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
'''

__all__ = ["TEMPLATE"]
