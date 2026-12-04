"""The measurement of the oracle design (engine 1.31.0 spec 5.13; `benchmarks/README.md`, "Rules measured on a set of their
own"): SW-DEP-001 and SW-DEP-002 scored against OSV.dev's own matcher. No model is used.

The frame is collected once into a folder outside every repository (it holds third-party text, so it is never committed and
never published) and holds one gzip JSON-lines file per kind of unit, each row `{kind, file, component, ecosystem, name,
version}` (a record-derived unit also `expected`):

    lockfiles --pins PINS --frame DIR      the lock files of the repositories PINS names, each fetched at its pinned commit
                                           (no checkout: the lock files are read from git's objects), read with
                                           `spellwarden_scan.manifests.read_manifest`; component: the repository owner
    launches --cfg-frame F... --occurrences F --frame DIR
                                           the packages the server entries of SW-CFG-015's frame launch, read with
                                           `spellwarden_scan.rules.config.launched_packages`; component: the entry's owner
    records --db DIR --frame DIR           for SW-DEP-002, each malicious-package record's package at one affected version
                                           and, for a record that lists versions only, at one version it does not list;
                                           component: the package's own namespace (`namespace`)
    measure --db DIR --frame DIR --candidate-commit SHA --frozen-at DATE [--reuse-answers]
                                           flags every unit with the engine's offline matcher against the database DIR
                                           (`spellwarden osv download DIR`, the same day), asks OSV.dev's `/v1/querybatch`
                                           for every unit's exact version, scores both rules and writes the raw per-unit
                                           results and `summary.json` (counts and the two records) into the frame folder;
                                           with --reuse-answers, the answers OSV.dev gave that day (saved in the frame
                                           folder) are scored again instead of asking again
    apply --summary F [--records FILE] [--rule ID]
                                           writes the records of a summary (or of one rule) into `measured_sets.json`

A unit is one `(file, ecosystem, name, version, group)`: a group is one finding's worth, the matched records of a dependency
joined by alias closure (`spellwarden_scan.rules.dependency.groups_of`), and the matcher's groups are those
`spellwarden_scan.scan.evaluate_dependencies` reports (checked for each dependency). A flagged unit is positive when OSV.dev's
answer for that exact version holds an id of its group, benign otherwise, and `error` when OSV.dev did not answer. Recall is the
groups of OSV.dev's answers that the matcher reports, over those groups. Only an exact version is asked: a dependency without one
is counted and left out of the frame, and so is a launch word that may be an option's value (never sent to OSV.dev, as in the
online lookup) and a docker image. Every message prints counts only, never a name, a path or a version."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import importlib.util
import json
import os
import posixpath
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from spellwarden_scan import RuleSet, agentconfig, osv
from spellwarden_scan.guardline import hidden_guard
from spellwarden_scan.manifests import LOCK_NAMES, MAX_BYTES, read_manifest
from spellwarden_scan.model import Dependency
from spellwarden_scan.rules.config import launched_packages
from spellwarden_scan.rules.dependency import groups_of
from spellwarden_scan.scan import evaluate_dependencies
from spellwarden_scan.versions import version_key

BENCHMARKS = Path(__file__).resolve().parent
RECORDS = BENCHMARKS / "measured_sets.json"
QUERYBATCH = "https://api.osv.dev/v1/querybatch"
USER_AGENT = "osv-oracle-measure/1"  # a generic client name: no contact detail
BATCH_MAX = 1000  # OSV.dev's limit of queries in one request
PAGES_MAX = 50
PAUSE_SECONDS = 1.0  # between two requests: a polite rate
ATTEMPTS = 3
UNIT_FILES = {"lockfile": "units-lockfile.jsonl.gz", "launch": "units-launch.jsonl.gz",
              "malicious-record": "units-malicious-record.jsonl.gz"}
ANSWERS, RESULTS, SUMMARY, PINS_READ = "osv-answers.jsonl.gz", "results.jsonl.gz", "summary.json", "lockfile-counts.json"
RULE_KINDS = {"SW-DEP-001": ("lockfile", "launch"), "SW-DEP-002": ("lockfile", "launch", "malicious-record")}
SETS = {"SW-DEP-001": "sw-dep-001-v1", "SW-DEP-002": "sw-dep-002-v1"}
FRAME_KIND = "dependency unit"
RECALL_METHOD = "units OSV.dev flagged that the frozen matcher reports, over the units OSV.dev flagged; 95% Wilson interval"
LIMIT_FRAME = ("It does not see a package outside a lock file, a launch without an exact version, a launch word that may be an "
               "option's value, or a docker image: none of them is in the frame.")
LIMIT_NAMESPACE = ("A unit derived from a malicious-package record counts under its package's own namespace: the scope of a "
                   "scoped npm package, else the package name, and the normalised project name on PyPI.")
LIMIT_RECORD_ONLY = ("No lock file or launch of the frame pins a malicious version, so every flagged unit is derived from a "
                     "malicious-package record.")
_HEX40 = re.compile(r"[0-9a-f]{40}")


def _measured_sets():
    spec = importlib.util.spec_from_file_location("measured_sets", BENCHMARKS / "measured_sets.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("measured_sets", module)
    spec.loader.exec_module(module)
    return module


ms = _measured_sets()


# --- files ----------------------------------------------------------------------------------------------------------------

def write_rows(path: Path, rows: Iterable[Mapping]) -> int:
    """Rows as one JSON line each in a gzip file with a fixed header, so the same rows give the same bytes."""
    path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with open(path, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as out:
        for row in rows:
            out.write((json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"))
            count += 1
    return count


def read_rows(path: Path) -> Iterator[dict]:
    if not path.exists():
        return
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def frozen_sha256(paths: Sequence[Path]) -> str:
    """SHA-256 of the sorted lines `<file name> <sha256>` of every file the score read (as the other designs' records)."""
    return hashlib.sha256("\n".join(sorted(f"{path.name} {sha256_file(path)}" for path in paths)).encode("utf-8")).hexdigest()


def _unit(kind: str, file: str, component: str, ecosystem: str, name: str, version: str, **more) -> dict:
    return {"kind": kind, "file": file, "component": component, "ecosystem": ecosystem, "name": name, "version": version,
            **more}


# --- lockfile units ---------------------------------------------------------------------------------------------------------

def vendored(path: str) -> bool:
    """`spellwarden_cli.manifest_files.vendored`: below `node_modules`, `.venv`, `venv` or `__pycache__`."""
    return any(segment in {"node_modules", ".venv", "venv", "__pycache__"} for segment in path.split("/")[:-1])


def lock_entries(listing: bytes) -> list[tuple[str, str, int]]:
    """`(path, blob, size)` of each lock file in `git ls-tree -r -l -z` output: a regular file (never a link) whose name is one
    of `manifests.LOCK_NAMES`, outside a vendored folder."""
    found = []
    for record in listing.split(b"\0"):
        if not record:
            continue
        head, _, path_bytes = record.partition(b"\t")
        mode, kind, blob, size = head.split()
        path = path_bytes.decode("utf-8", "replace")
        if kind != b"blob" or mode not in (b"100644", b"100755"):
            continue
        if posixpath.basename(path) in LOCK_NAMES and not vendored(path):
            found.append((path, blob.decode("ascii"), int(size) if size.isdigit() else MAX_BYTES + 1))
    return sorted(found)


def lockfile_units(file: str, component: str, path: str, content: bytes, counts: Counter) -> list[dict]:
    """The units of one lock file, read with the engine's reader; a dependency without an exact version is counted only."""
    read = read_manifest(path, content)
    if read.error is not None:
        counts[f"lockfile_error:{read.error}"] += 1
        return []
    units = []
    for dependency in read.dependencies:
        if dependency.version is None:
            counts["lockfile_without_version"] += 1
            continue
        units.append(_unit("lockfile", file, component, dependency.ecosystem, dependency.name, dependency.version))
    return units


def _git(*args: str, cwd: Path | None = None) -> bytes:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"}
    done = subprocess.run(["git", "-c", "protocol.allow=never", "-c", "protocol.https.allow=always", *args], cwd=cwd,
                          capture_output=True, check=False, env=env, timeout=600)
    if done.returncode != 0:
        raise OSError(f"git {args[0]} exited {done.returncode}")
    return done.stdout


def collect_lockfiles(pins: Sequence[Mapping], frame: Path, git: Callable[..., bytes] = _git) -> Counter:
    """Fetch each pinned repository (shallow, no checkout, no tags) into `frame/repos/NNN` and write the units of its lock
    files. A pin is `{repo_url, commit, owner}`."""
    counts: Counter = Counter()
    units: list[dict] = []
    for number, pin in enumerate(sorted(pins, key=lambda p: (p["owner"].lower(), p["repo_url"], p["commit"]))):
        if _HEX40.fullmatch(pin["commit"]) is None or not pin["repo_url"].startswith("https://"):
            counts["pin_refused"] += 1
            continue
        folder = frame / "repos" / f"{number:03d}"
        try:
            if not (folder / ".git").is_dir():
                folder.mkdir(parents=True, exist_ok=True)
                git("init", "-q", str(folder))
            git("fetch", "-q", "--depth", "1", "--no-tags", pin["repo_url"], pin["commit"], cwd=folder)
            listing = git("ls-tree", "-r", "-l", "-z", "--full-tree", pin["commit"], cwd=folder)
        except (OSError, subprocess.SubprocessError):
            counts["repository_not_fetched"] += 1
            continue
        counts["repositories"] += 1
        found = lock_entries(listing)
        if found:
            counts["repositories_with_lock_file"] += 1
        component = pin["owner"].lower()
        for path, blob, size in found:
            if size > MAX_BYTES:
                counts["lockfile_over_cap"] += 1
                continue
            content = git("cat-file", "blob", blob, cwd=folder)
            counts["lockfiles"] += 1
            units += lockfile_units(f"{pin['repo_url']}@{pin['commit']}:{path}", component, path, content, counts)
    counts["units"] = write_rows(frame / UNIT_FILES["lockfile"], _unique(units))
    (frame / PINS_READ).write_text(json.dumps(dict(sorted(counts.items())), indent=1) + "\n", encoding="utf-8")
    return counts


def _unique(units: Iterable[dict]) -> list[dict]:
    """Each `(file, ecosystem, normalised name, version)` once, in a fixed order."""
    seen: dict[tuple, dict] = {}
    for unit in units:
        seen.setdefault((unit["file"], unit["ecosystem"], osv.normalise(unit["ecosystem"], unit["name"]), unit["version"]),
                        unit)
    return [seen[key] for key in sorted(seen)]


# --- launch units ---------------------------------------------------------------------------------------------------------

def entry_document(view: Mapping) -> bytes:
    """The one-server `.mcp.json` of a SW-CFG-015 frame entry's view, as that set's entry mode writes it."""
    server: dict = {}
    if view.get("transport") in ("stdio", "http", "sse"):
        server["type"] = view["transport"]
    if view.get("command"):
        server["command"] = view["command"]
    server["args"] = list(view.get("args") or [])
    if view.get("url"):
        server["url"] = view["url"]
    server["env"] = {key: "<value>" for key in view.get("env") or []}
    return json.dumps({"mcpServers": {view.get("name") or "server": server}}, ensure_ascii=False).encode("utf-8")


def launch_units(rows: Iterable[Mapping], owners: Mapping[str, str], counts: Counter) -> list[dict]:
    """The units of the packages each frame entry launches (the offline scan's reading, without the words the online lookup
    never sends); component: the smallest owner name of the entry's occurrences."""
    units = []
    for row in rows:
        counts["entries"] += 1
        view = (row.get("entry") or {}).get("view")
        if not isinstance(view, Mapping) or row["id"] not in owners:
            counts["entry_unread"] += 1
            continue
        document = agentconfig.parse_document("mcp", ".mcp.json", entry_document(view))
        for server in document.servers:
            if server.command and hidden_guard(server.command, server.args):
                counts["launch_behind_guard"] += 1
                continue
            for package in launched_packages(server):
                if package.ecosystem == "docker":
                    counts["launch_docker"] += 1
                elif package.ambiguous:
                    counts["launch_ambiguous"] += 1
                elif package.version is None:
                    counts["launch_without_version"] += 1
                else:
                    units.append(_unit("launch", row["id"], owners[row["id"]], package.ecosystem, package.name,
                                       package.version))
    return _unique(units)


def collect_launches(frames: Sequence[Path], occurrences: Path, frame: Path) -> Counter:
    counts: Counter = Counter()
    owners = {}
    for row in read_rows(occurrences):
        names = sorted({str(item[0]).lower() for item in row.get("occurrences") or [] if item})
        if names:
            owners[row["id"]] = names[0]
    rows = [row for path in frames for row in read_rows(path)]
    counts["units"] = write_rows(frame / UNIT_FILES["launch"], launch_units(rows, owners, counts))
    return counts


# --- record-derived units -------------------------------------------------------------------------------------------------

def _sorted_versions(ecosystem: str, versions: Iterable[str]) -> list[str]:
    keyed = [(version_key(ecosystem, text), text) for text in versions]
    return [text for _key, text in sorted((pair for pair in keyed if pair[0] is not None), key=lambda pair: pair[0])]


def _bumped(ecosystem: str, text: str) -> str | None:
    """A version just above `text`: the last number of its release part plus one, any suffix dropped."""
    match = re.match(r"v?(\d+(?:\.\d+)*)", text)
    if match is None:
        return None
    parts = [int(part) for part in match.group(1).split(".")]
    if ecosystem == "npm":
        parts = (parts + [0, 0, 0])[:3]
    parts[-1] += 1
    return ".".join(map(str, parts))


def not_listed(ecosystem: str, versions: Sequence[str]) -> str | None:
    """A version a `versions[]`-only record does not list: above the highest listed one, never equal to a listed one."""
    ordered = _sorted_versions(ecosystem, versions)
    if not ordered:
        return None
    listed = {version_key(ecosystem, text) for text in ordered} | {None}
    candidate = ordered[-1]
    for _ in range(20):
        candidate = _bumped(ecosystem, candidate)
        if candidate is None:
            return None
        if version_key(ecosystem, candidate) not in listed and candidate not in versions:
            return candidate
    return None


def affected_version(ecosystem: str, entry: osv.OsvAffected) -> str | None:
    """One version the entry says is affected: the lowest listed version, else the first `introduced` version of a range
    above "0", else `0.0.1` for a range that holds every version from "0"."""
    listed = _sorted_versions(ecosystem, entry.versions)
    if listed:
        return listed[0]
    if entry.versions:
        return sorted(entry.versions)[0]
    events = [value for osv_range in entry.ranges for kind, value in osv_range.events if kind == "introduced"]
    for value in events:
        if value != "0" and version_key(ecosystem, value) is not None:
            return value
    return "0.0.1" if "0" in events else None


def namespace(ecosystem: str, name: str) -> str:
    """The component of a record-derived unit (owner decision, README "Rules measured on a set of their own"): the package's own
    namespace, the scope of a scoped npm package (`@scope`), else the package name; on PyPI the normalised project name. The
    ecosystem is part of it, so a name on npm and the same name on PyPI are two namespaces."""
    if ecosystem == "npm" and name.startswith("@") and "/" in name:
        return f"npm:{name.split('/', 1)[0]}"
    return f"{ecosystem}:{osv.normalise(ecosystem, name)}"


def record_units(records: Iterable[tuple[str, str, osv.OsvRecord]], counts: Counter) -> list[dict]:
    """From each malicious-package record `(ecosystem, normalised name, record)`: its package at one affected version and, for
    an entry that lists versions only, at one version it does not list."""
    units = []
    for ecosystem, name, record in records:
        counts["records"] += 1
        entries = [entry for entry in record.affected
                   if entry.ecosystem == ecosystem and osv.normalise(ecosystem, entry.name) == name]
        if not entries:
            counts["record_without_entry"] += 1
            continue
        entry = entries[0]
        version = affected_version(ecosystem, entry)
        if version is None:
            counts["record_without_version"] += 1
        else:
            units.append(_unit("malicious-record", record.id, namespace(ecosystem, entry.name), ecosystem, entry.name,
                               version, expected="affected"))
        if entry.versions and not entry.ranges:
            other = not_listed(ecosystem, entry.versions)
            if other is None:
                counts["record_without_unlisted_version"] += 1
            else:
                units.append(_unit("malicious-record", record.id, namespace(ecosystem, entry.name), ecosystem,
                                   entry.name, other, expected="not_listed"))
    return _unique(units)


def database_malicious(database) -> Iterator[tuple[str, str, osv.OsvRecord]]:
    """Every malicious-package record of an offline database (`spellwarden_cli.osv_db.OsvDatabase`), one per package row."""
    import zlib

    rows = database.connection.execute("SELECT ecosystem, name, body FROM records WHERE id LIKE 'MAL-%' ORDER BY ecosystem, "
                                       "name, id")
    for ecosystem, name, body in rows:
        yield ecosystem, name, osv.OsvRecord.from_dict(json.loads(zlib.decompress(body)))


# --- matching, the oracle and the score ----------------------------------------------------------------------------------

@dataclass(frozen=True)
class KeyGroup:
    ids: frozenset[str]  # the group's ids, aliases included
    matched: frozenset[str]  # the ids of the group the matcher matched (empty for a group of OSV.dev's answer only)
    malicious: bool


def _rule_of(malicious: bool) -> str:
    return "SW-DEP-002" if malicious else "SW-DEP-001"


def matcher_ids(records: Sequence[osv.OsvRecord], dependency: Dependency) -> tuple[list[str], list[osv.OsvRecord], dict]:
    """The offline branch of `evaluate_dependencies` for one dependency with a version: the ids `osv.affects` matches."""
    ids, read, fixed = [], [], {}
    for record in records:
        if record.withdrawn:
            continue
        match = osv.affects(record, dependency)
        if match is not None:
            ids.append(record.id)
            read.append(record)
            fixed[record.id] = match.fixed
    return ids, read, fixed


def judge_key(key: tuple[str, str, str], records: Sequence[osv.OsvRecord], answer: set[str] | None,
              rules: RuleSet) -> tuple[list[KeyGroup], list[KeyGroup], int]:
    """`(matcher groups, OSV.dev groups, unread)` of one `(ecosystem, normalised name, version)`. The matcher's groups are
    checked against the findings `evaluate_dependencies` gives for the same dependency (count and representative ids)."""
    ecosystem, name, version = key
    dependency = Dependency(ecosystem, name, version, "frame", None, "lockfile")
    ids, read, fixed = matcher_ids(records, dependency)
    mine = groups_of(dependency, ids, read, fixed) if ids else []
    result = evaluate_dependencies([dependency], {(ecosystem, name): list(records)}, rules, lookup="offline",
                                   max_findings=10_000)
    if sorted(f.advisory.id for f in result.findings) != sorted(group.representative for group in mine):
        raise RuntimeError("the matcher's groups differ from the findings evaluate_dependencies reports")
    by_id = {record.id: record for record in records}
    theirs: list = []
    if answer:
        known = [by_id[i] for i in sorted(answer) if i in by_id]
        theirs = groups_of(dependency, sorted(answer), known, {})
    matcher = [KeyGroup(frozenset(g.ids), frozenset(i for i in g.ids if i in ids), g.malicious) for g in mine]
    oracle = [KeyGroup(frozenset(g.ids), frozenset(), g.malicious) for g in theirs]
    return matcher, oracle, len(result.unread)


def label(group: KeyGroup, oracle: Sequence[KeyGroup], answer: set[str] | None) -> str:
    """`positive` when OSV.dev's answer holds an id of the matcher's group (or of an OSV.dev group linked to it by an alias),
    `benign` otherwise, `error` when OSV.dev did not answer."""
    if answer is None:
        return "error"
    linked = set(group.ids)
    for other in oracle:
        if other.ids & linked:
            linked |= other.ids
    return "positive" if linked & answer else "benign"


def reported(group: KeyGroup, matcher: Sequence[KeyGroup]) -> bool:
    """Whether the matcher reports an OSV.dev group: a matcher group of the same rule shares an id with it."""
    return any(mine.malicious == group.malicious and mine.ids & group.ids for mine in matcher)


def post_json(url: str, payload: Mapping) -> dict:
    request = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), method="POST",
                                     headers={"Content-Type": "application/json", "User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=120) as response:  # noqa: S310 - a fixed https URL
        return json.loads(response.read())


def ask_osv(keys: Sequence[tuple[str, str, str]], post: Callable[[str, Mapping], dict] = post_json,
            pause: float = PAUSE_SECONDS, sleep: Callable[[float], None] = time.sleep) -> dict[tuple, set[str] | None]:
    """OSV.dev's ids for each exact version, `None` for a key it did not answer whole: batches of `BATCH_MAX`, each page of a
    paged answer asked again with its token, `ATTEMPTS` tries a request, `pause` seconds between requests."""
    answers: dict[tuple, set[str] | None] = {key: set() for key in keys}
    pending: list[tuple[tuple, str | None]] = [(key, None) for key in keys]
    pages: Counter = Counter()
    first = True
    while pending:
        chunk, pending = pending[:BATCH_MAX], pending[BATCH_MAX:]
        queries = []
        for (ecosystem, name, version), token in chunk:
            query: dict = {"package": {"ecosystem": ecosystem, "name": name}, "version": version}
            if token is not None:
                query["page_token"] = token
            queries.append(query)
        results = None
        for attempt in range(ATTEMPTS):
            if not first:
                sleep(pause * (attempt + 1))
            first = False
            try:
                body = post(QUERYBATCH, {"queries": queries})
            except (OSError, ValueError, urllib.error.URLError):
                continue
            if isinstance(body, Mapping) and isinstance(body.get("results"), list) and len(body["results"]) == len(chunk):
                results = body["results"]
                break
        for index, (key, _token) in enumerate(chunk):
            result = results[index] if results is not None else None
            if not isinstance(result, Mapping) or answers[key] is None:
                answers[key] = None
                continue
            vulns = result.get("vulns") or []
            if not isinstance(vulns, list) or not all(isinstance(v, Mapping) and isinstance(v.get("id"), str) for v in vulns):
                answers[key] = None
                continue
            answers[key].update(v["id"] for v in vulns)
            token = result.get("next_page_token")
            if isinstance(token, str) and token:
                pages[key] += 1
                if pages[key] >= PAGES_MAX:
                    answers[key] = None
                else:
                    pending.append((key, token))
    return answers


def _wilson_block(found: int, total: int) -> dict:
    low, high = ms.wilson(found, total)
    return {"value": round(found / total, 6) if total else 0.0, "low": round(low, 6), "high": round(high, 6)}


def score(units: Sequence[Mapping], judged: Mapping[tuple, tuple[list[KeyGroup], list[KeyGroup]]],
          answers: Mapping[tuple, set[str] | None]) -> tuple[dict, list[dict]]:
    """`(per-rule counts, per-unit results)`. Per rule: the frame (units and components of its kinds), the flagged units and
    their labels, the components of the flagged units, and recall's counts."""
    counts = {rule: {"frame_units": 0, "frame_components": set(), "flagged": 0, "positive": 0, "benign": 0, "ambiguous": 0,
                     "error": 0, "flagged_components": set(), "oracle_flagged": 0, "oracle_reported": 0, "by_kind": Counter()}
              for rule in RULE_KINDS}
    results = []
    for unit in units:
        key = (unit["ecosystem"], osv.normalise(unit["ecosystem"], unit["name"]), unit["version"])
        matcher, oracle = judged[key]
        answer = answers.get(key)
        for rule, kinds in RULE_KINDS.items():
            if unit["kind"] in kinds:
                counts[rule]["frame_units"] += 1
                counts[rule]["frame_components"].add(unit["component"])
        row = {**unit, "flagged": [], "oracle": [], "answered": answer is not None}
        for group in matcher:
            rule = _rule_of(group.malicious)
            if unit["kind"] not in RULE_KINDS[rule]:
                continue
            verdict = label(group, oracle, answer)
            block = counts[rule]
            block["flagged"] += 1
            block[verdict] += 1
            block["flagged_components"].add(unit["component"])
            block["by_kind"][f"{unit['kind']}:{verdict}"] += 1
            row["flagged"].append({"rule": rule, "ids": sorted(group.ids), "label": verdict})
        for group in oracle if answer is not None else ():
            rule = _rule_of(group.malicious)
            if unit["kind"] not in RULE_KINDS[rule]:
                continue
            found = reported(group, matcher)
            counts[rule]["oracle_flagged"] += 1
            counts[rule]["oracle_reported"] += int(found)
            counts[rule]["by_kind"][f"{unit['kind']}:oracle_{'reported' if found else 'missed'}"] += 1
            row["oracle"].append({"rule": rule, "ids": sorted(group.ids), "reported": found})
        results.append(row)
    for block in counts.values():
        block["frame_components"] = len(block["frame_components"])
        block["flagged_components"] = len(block["flagged_components"])
        block["by_kind"] = dict(sorted(block["by_kind"].items()))
    return counts, results


def build_record(rule: str, block: Mapping, *, collected: str, measured_on: str, frozen_at: str, candidate_commit: str,
                 frozen_hash: str) -> dict:
    """The oracle record of one rule from its counts: `measured` when the count gate passed and the high bar is met, else
    `withdrawn` with the reason the counts give."""
    positive, benign = block["positive"], block["benign"]
    labelled = positive + benign
    gate = block["flagged"] >= ms.G0_UNITS and block["flagged_components"] >= ms.G0_COMPONENTS
    high = ms.severity_for(positive, benign) == "high"
    limits = [ms.ORACLE_LIMIT, LIMIT_FRAME]
    if "malicious-record" in RULE_KINDS[rule]:
        limits.append(LIMIT_NAMESPACE)
        by_kind = block.get("by_kind", {})
        if block["flagged"] and not any(by_kind.get(f"{kind}:{label}") for kind in ("lockfile", "launch")
                                        for label in ("positive", "benign", "ambiguous", "error")):
            limits.append(LIMIT_RECORD_ONLY)
    record = {
        "status": "measured" if gate and high else "withdrawn", "design": "oracle", "set": SETS[rule],
        "frozen_sha256": frozen_hash, "frozen_at": frozen_at, "measured_on": measured_on, "candidate_commit": candidate_commit,
        "frame": {"units": block["frame_units"], "kind": FRAME_KIND, "collected": collected,
                  "components": block["frame_components"]},
        "g0": {"flagged_units": block["flagged"], "components": block["flagged_components"], "passed": gate},
        "scored": {name: block[name] for name in ("flagged", "positive", "benign", "ambiguous", "error")},
        "precision": _wilson_block(positive, labelled),
        "recall": {**_wilson_block(block["oracle_reported"], block["oracle_flagged"]), "method": RECALL_METHOD},
        "kinds": list(RULE_KINDS[rule]), "limits": limits,
    }
    if record["status"] == "withdrawn":
        record["reason"] = ("g0_failed" if not gate else "not_assessable" if labelled < ms.MIN_LABELLED
                            else "precision_below_bar")
    return record


def load_units(frame: Path) -> list[dict]:
    return [row for kind in UNIT_FILES for row in read_rows(frame / UNIT_FILES[kind])]


def measure(frame: Path, database, *, candidate_commit: str, frozen_at: str, measured_on: str, collected: str,
            database_files: Sequence[Path], post: Callable[[str, Mapping], dict] = post_json, pause: float = PAUSE_SECONDS,
            sleep: Callable[[float], None] = time.sleep, reuse_answers: bool = False) -> dict:
    """Flag, ask, score and write: `ANSWERS` and `RESULTS` (raw, per unit) and `SUMMARY` (counts and the two records) into
    `frame`. `database` answers `records(ecosystem, normalised name)`. With `reuse_answers`, the saved `ANSWERS` are scored
    again (they must hold every key of the frame) and OSV.dev is not asked."""
    units = load_units(frame)
    keys = sorted({(u["ecosystem"], osv.normalise(u["ecosystem"], u["name"]), u["version"]) for u in units})
    records = {key: database.records(key[0], key[1]) for key in keys}
    if reuse_answers:
        saved = {tuple(row["key"]): (set(row["ids"]) if row["ids"] is not None else None)
                 for row in read_rows(frame / ANSWERS)}
        if not set(keys) <= set(saved):
            raise RuntimeError(f"the saved answers lack {len(set(keys) - set(saved))} keys of the frame")
        answers = {key: saved[key] for key in keys}
    else:
        answers = ask_osv(keys, post=post, pause=pause, sleep=sleep)
    write_rows(frame / ANSWERS, ({"key": list(key), "ids": sorted(answers[key]) if answers[key] is not None else None}
                                 for key in keys))
    rules = RuleSet.baseline()
    judged, unread = {}, 0
    for key in keys:
        matcher, oracle, missed = judge_key(key, records[key], answers[key], rules)
        judged[key] = (matcher, oracle)
        unread += missed
    counts, results = score(units, judged, answers)
    write_rows(frame / RESULTS, results)
    read_files = [frame / UNIT_FILES[kind] for kind in UNIT_FILES if (frame / UNIT_FILES[kind]).exists()]
    frozen_hash = frozen_sha256([*read_files, frame / ANSWERS, *database_files])
    record_of = {rule: build_record(rule, counts[rule], collected=collected, measured_on=measured_on, frozen_at=frozen_at,
                                    candidate_commit=candidate_commit, frozen_hash=frozen_hash) for rule in RULE_KINDS}
    for rule, record in record_of.items():
        problems = ms.check_record(rule, record)
        if problems:
            raise RuntimeError(f"{rule}: the record does not pass check_record: {problems}")
    summary = {"keys": len(keys), "keys_unanswered": sum(1 for key in keys if answers[key] is None), "unread_records": unread,
               "units_by_kind": dict(Counter(u["kind"] for u in units)),
               "components_by_kind": {kind: len({u["component"] for u in units if u["kind"] == kind}) for kind in UNIT_FILES},
               "counts": counts, "records": record_of}
    (frame / SUMMARY).write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return summary


def apply(summary: Mapping, records_path: Path = RECORDS, rule: str | None = None) -> list[str]:
    """Write the summary's records (or the record of `rule` only) over the rules' records in `measured_sets.json`; the problems
    of the new file, and nothing written when there is one."""
    document = ms.load(records_path)
    for rule_id, record in summary["records"].items():
        if rule is None or rule_id == rule:
            document["rules"][rule_id] = record
    problems = ms.check_document(document)
    if not problems:
        records_path.write_text(ms.dump(document), encoding="utf-8")
    return problems


# --- the command ----------------------------------------------------------------------------------------------------------

def _print_counts(title: str, counts: Mapping) -> None:
    print(f"{title}: " + ", ".join(f"{key} {value}" for key, value in sorted(counts.items())))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="measure_oracle.py", description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    lock = commands.add_parser("lockfiles")
    lock.add_argument("--pins", type=Path, required=True)
    lock.add_argument("--frame", type=Path, required=True)
    launch = commands.add_parser("launches")
    launch.add_argument("--cfg-frame", type=Path, action="append", required=True)
    launch.add_argument("--occurrences", type=Path, required=True)
    launch.add_argument("--frame", type=Path, required=True)
    derived = commands.add_parser("records")
    derived.add_argument("--db", type=Path, required=True)
    derived.add_argument("--frame", type=Path, required=True)
    run = commands.add_parser("measure")
    run.add_argument("--db", type=Path, required=True)
    run.add_argument("--frame", type=Path, required=True)
    run.add_argument("--candidate-commit", required=True)
    run.add_argument("--frozen-at", required=True)
    run.add_argument("--measured-on", default=time.strftime("%Y-%m-%d", time.gmtime()))
    run.add_argument("--collected", default=None)
    run.add_argument("--reuse-answers", action="store_true")
    put = commands.add_parser("apply")
    put.add_argument("--summary", type=Path, required=True)
    put.add_argument("--records", type=Path, default=RECORDS)
    put.add_argument("--rule", choices=tuple(RULE_KINDS), default=None)
    args = parser.parse_args(argv)
    if args.command == "lockfiles":
        _print_counts("lockfiles", collect_lockfiles(json.loads(args.pins.read_text(encoding="utf-8")), args.frame))
    elif args.command == "launches":
        _print_counts("launches", collect_launches(args.cfg_frame, args.occurrences, args.frame))
    elif args.command in ("records", "measure"):
        from spellwarden_cli.osv_db import DATABASE, OsvDatabase

        database = OsvDatabase.open(args.db)
        try:
            if args.command == "records":
                counts: Counter = Counter()
                counts["units"] = write_rows(args.frame / UNIT_FILES["malicious-record"],
                                             record_units(database_malicious(database), counts))
                _print_counts("records", counts)
            else:
                if _HEX40.fullmatch(args.candidate_commit) is None:
                    parser.error("--candidate-commit is not a 40-hex commit")
                summary = measure(args.frame, database, candidate_commit=args.candidate_commit, frozen_at=args.frozen_at,
                                  measured_on=args.measured_on, collected=args.collected or args.measured_on,
                                  database_files=[args.db / DATABASE], reuse_answers=args.reuse_answers)
                print(f"keys {summary['keys']}, unanswered {summary['keys_unanswered']}, unread records "
                      f"{summary['unread_records']}")
                _print_counts("units by kind", summary["units_by_kind"])
                _print_counts("components by kind", summary["components_by_kind"])
                for rule, record in summary["records"].items():
                    print(f"{rule}: {json.dumps(record, sort_keys=True)}")
                    _print_counts(f"{rule} by kind", summary["counts"][rule]["by_kind"])
        finally:
            database.close()
    else:
        problems = apply(json.loads(args.summary.read_text(encoding="utf-8")), args.records, args.rule)
        for problem in problems:
            print(problem)
        return 1 if problems else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
