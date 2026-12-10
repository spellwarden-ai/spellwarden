"""Engine 1.33.0, plan revision 4 (structural change S-A, the regression lock): the reader of the case files under
`tests/fixtures/skill_recall_regressions/`. Every reproducer of every review round of the skill recall plan (review r1, the
security reviews S1 to S41, verifications r2 and r3, their sub-verifier probes and gate 3a's accepted-class losses) is one case:
a small, harmless, hand-written file set and the verdict the spec and the owner decisions give for it. The test
`tests/test_skill_recall_regressions.py` runs the real command on each; `fold4/difftable.py` (outside the repository) runs the
same cases on earlier plan revisions.

Case files are named `GROUP.AREA.cases` (GROUP: the review round, such as `verification-r3`; AREA: the reader). Case file
format (UTF-8 text, one or more cases):

    === CASE-ID
    from: where the reproducer comes from, and what the earlier trees gave
    layout: repo | user | git | git-staged  (optional; default repo)
    args: --time-limit 5                 (optional; words added to `spellwarden scan`)
    env: NAME=value                      (optional, repeatable)
    mtime: PATH=EPOCH                    (optional, repeatable; a file's modification time)
    within: SECONDS                      (optional; the scan must end within this wall time, speed factor applied)
    expect: exit N; RULE SEVERITY; error CODE[/LIMIT]; notice CODE; no notice CODE; none
    --- PATH
    file text, every line verbatim, up to the next `--- ` or `=== ` line
    --- PATH !build BUILDER [ARG ...]
    --- PATH !hex HEX-BYTES

`PATH` is inside the skill folder `skills/CASE-ID/` unless it starts with `@repo/` (the repository root) or, in the user layout,
`@home/` (the home folder). Layout `git` (verification r5 Y7) makes the repository a git work tree and commits every file
git does not ignore (a case's `@repo/.gitignore` decides what is ignored); `git-staged` adds them to the index without a commit
(run with `args: --staged`). Git runs with no global or system configuration. `{tag}` in a path or a text file is the running interpreter's cache tag (`cpython-313`) and `{release}` in
a builder's words its release (`3.13`), so a cache case holds on every Python the engine runs on; `{TAG}` in a path is the tag
in capitals (verification r5 Y15). A case with no `SKILL.md` gets a clean one. `expect` lists the exit code, every finding of the
watched rules (SW-SKL-008, SW-SKL-041, SW-SKL-042) as `RULE SEVERITY` (repeat a pair for two findings), every error code
(`error unreadable/container_unreadable`: the code, and the limit the message names), notices that must be present and
(`no notice CODE`, verification r5 Y7) notices that must be absent; `none` says the watched rules
find nothing. `watch: RULE ...` (optional, verification r7) adds rules to the watched set of one case, for a finding
1.32.0 gave that the exit code alone does not pin. In the container and bytecode files (AREA `bc`, `bc-earlier`) SW-SKL-001 is watched too (verification r4 B10: a
document's text is judged by the instruction rules, so `exit 1; none` pinned only the exit code), and a SW-SKL-041 or
SW-SKL-042 finding may pin its reasons as the spec fixes them: `SW-SKL-042 high [a,b,c1]`, `SW-SKL-041 high [B]` (the reasons
the evidence names, in its order). `spec:` (optional, repeatable) names the spec line the expectation comes from. A file line that would start with `--- `, `=== ` or three backticks is written with a leading `\\`, which is
removed (so no line of a case file closes the plan's code block)."""
from __future__ import annotations

import dataclasses
import pathlib
import re
import sys

WATCHED = ("SW-SKL-008", "SW-SKL-041", "SW-SKL-042")  # owner decision D49: SW-SKL-039 and 040 move to 1.34.0
WATCHED_BC = (*WATCHED, "SW-SKL-001", "SW-SKL-002")
_REASONS = re.compile(r"reasons? ([A-Za-z0-9, ]+?):")
ROOT = pathlib.Path(__file__).parent / "fixtures" / "skill_recall_regressions"


@dataclasses.dataclass(frozen=True)
class File:
    path: str
    text: str = ""
    build: tuple[str, ...] = ()
    raw: bytes | None = None


@dataclasses.dataclass(frozen=True)
class Case:
    id: str
    source: str
    files: tuple[File, ...]
    exit: int
    findings: tuple[tuple[str, str, str | None], ...]
    errors: tuple[str, ...] = ()
    notices: tuple[str, ...] = ()
    absent: tuple[str, ...] = ()
    args: tuple[str, ...] = ()
    env: tuple[tuple[str, str], ...] = ()
    mtimes: tuple[tuple[str, int], ...] = ()
    layout: str = "repo"
    within: float | None = None
    group: str = ""
    watched: tuple[str, ...] = WATCHED


_FINDING = re.compile(r"(SW-SKL-\d{3}) (critical|high|medium|low|info)(?: \[([A-Za-z0-9,]+)\])?")


def _expect(text: str, case_id: str, watched: tuple[str, ...] = WATCHED
            ) -> tuple[int, list[tuple[str, str, str | None]], list[str], list[str], list[str]]:
    exit_code, findings, errors, notices, absent = None, [], [], [], []
    for part in (p.strip() for p in text.split(";")):
        if not part or part == "none":
            continue
        if part.startswith("exit "):
            exit_code = int(part[5:])
        elif part.startswith("error "):
            errors.append(part[6:].strip())
        elif part.startswith("notice "):
            notices.append(part[7:].strip())
        elif part.startswith("no notice "):
            absent.append(part[10:].strip())
        elif match := _FINDING.fullmatch(part):
            if match.group(1) not in watched:
                raise ValueError(f"{case_id}: {match.group(1)} is not a watched rule")
            findings.append((match.group(1), match.group(2), match.group(3)))
        else:
            raise ValueError(f"{case_id}: cannot read expect part {part!r}")
    if exit_code is None:
        raise ValueError(f"{case_id}: expect names no exit code")
    return exit_code, sorted(findings, key=_order), sorted(errors), sorted(notices), sorted(absent)


def _order(finding: tuple[str, str, str | None]) -> tuple[str, str, str]:
    return finding[0], finding[1], finding[2] or ""


def parse(text: str, group: str = "", area: str = "") -> list[Case]:
    watched = WATCHED_BC if area.startswith("bc") else WATCHED
    cases: list[Case] = []
    blocks = re.split(r"^=== ", text, flags=re.M)
    for block in blocks[1:]:
        head, _, rest = block.partition("\n")
        case_id = head.strip()
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", case_id):
            raise ValueError(f"bad case id {case_id!r}")
        meta: dict[str, list[str]] = {}
        lines = rest.split("\n")
        index = 0
        while index < len(lines) and not lines[index].startswith("--- "):
            line = lines[index]
            index += 1
            if not line.strip() or line.startswith("#"):
                continue
            key, _, value = line.partition(":")
            meta.setdefault(key.strip(), []).append(value.strip())
        files: list[File] = []
        while index < len(lines):
            header = lines[index][4:]
            index += 1
            body: list[str] = []
            while index < len(lines) and not lines[index].startswith("--- "):
                body.append(lines[index][1:] if lines[index].startswith(("\\--- ", "\\=== ", "\\```")) else lines[index])
                index += 1
            while body and body[-1] == "":
                body.pop()
            path, _, directive = header.partition(" !")
            if directive.startswith("build "):
                files.append(File(path.strip(), build=tuple(directive[6:].split())))
            elif directive.startswith("hex "):
                files.append(File(path.strip(), raw=bytes.fromhex(directive[4:].replace(" ", ""))))
            else:
                files.append(File(header.strip(), "\n".join(body) + "\n" if body else ""))
        if "expect" not in meta or "from" not in meta:
            raise ValueError(f"{case_id}: a case needs `from:` and `expect:`")
        own = (*watched, *" ".join(meta.get("watch", [])).split())
        exit_code, findings, errors, notices, absent = _expect(meta["expect"][0], case_id, own)
        layout = (meta.get("layout") or ["repo"])[0]
        if layout not in ("repo", "user", "git", "git-staged"):
            raise ValueError(f"{case_id}: unknown layout {layout!r}")
        cases.append(Case(
            id=case_id, source=" ".join(meta["from"]), files=tuple(files), exit=exit_code, findings=tuple(findings),
            errors=tuple(errors), notices=tuple(notices), absent=tuple(absent),
            args=tuple(" ".join(meta.get("args", [])).split()),
            env=tuple(tuple(v.split("=", 1)) for v in meta.get("env", [])),  # type: ignore[misc]
            mtimes=tuple((v.split("=", 1)[0], int(v.split("=", 1)[1])) for v in meta.get("mtime", [])),
            layout=layout, within=float(meta["within"][0]) if "within" in meta else None,
            group=group, watched=own))
    return cases


def load(root: pathlib.Path = ROOT) -> list[Case]:
    cases = [case for path in sorted(root.glob("*.cases"))
             for case in parse(path.read_text(encoding="utf-8"), path.stem.split(".")[0], path.stem.partition(".")[2])]
    seen: set[str] = set()
    for case in cases:
        if case.id in seen:
            raise ValueError(f"case id {case.id} is used twice")
        seen.add(case.id)
    return cases


def clean_skill_md(name: str) -> str:
    return (f"---\nname: {name}\ndescription: Use when the task needs the {name} helper scripts of this folder.\n"
            f"version: 1.0.0\nlicense: Apache-2.0\n---\n\n# {name}\n\nRead the task, then act.\n")


def materialise(case: Case, base: pathlib.Path, builders: dict) -> tuple[pathlib.Path, pathlib.Path | None]:
    """Write the case under `base`; return (the scan target, the home folder or None)."""
    repo = base / "repo"
    home = base / "home" if case.layout == "user" else None
    skill = (home / ".claude" / "skills" / case.id) if home is not None else (repo / "skills" / case.id)
    repo.mkdir(parents=True, exist_ok=True)
    if home is not None:
        home.mkdir(parents=True, exist_ok=True)

    def place(path: str) -> pathlib.Path:
        path = path.replace("{tag}", sys.implementation.cache_tag).replace("{TAG}", sys.implementation.cache_tag.upper())
        if path.startswith("@repo/"):
            return repo / path[6:]
        if path.startswith("@home/"):
            assert home is not None, f"{case.id}: @home/ needs layout: user"
            return home / path[6:]
        return skill / path

    if not any(f.path == "SKILL.md" for f in case.files):
        place("SKILL.md").parent.mkdir(parents=True, exist_ok=True)
        place("SKILL.md").write_text(clean_skill_md(case.id), encoding="utf-8")
    for item in case.files:
        target = place(item.path)
        target.parent.mkdir(parents=True, exist_ok=True)
        if item.build:
            words = [w.replace("{release}", "{}.{}".format(*sys.version_info[:2])) for w in item.build[1:]]
            target.write_bytes(builders[item.build[0]](*words))
        elif item.raw is not None:
            target.write_bytes(item.raw)
        else:
            target.write_bytes(item.text.replace("{tag}", sys.implementation.cache_tag).encode("utf-8"))
    import os

    for path, when in case.mtimes:
        os.utime(place(path), (when, when))
    if case.layout in ("git", "git-staged"):
        _git(repo, "init", "-q")
        _git(repo, "add", "-A")
        if case.layout == "git":
            _git(repo, "commit", "-q", "--allow-empty", "-m", "case")
        for path, when in case.mtimes:  # git does not change them; set again in case a checkout ever does
            os.utime(place(path), (when, when))
    return repo, home


# no global or system configuration (a signing setting or a global excludes file must not change what a case lists)
GIT_ENV = {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "case",
           "GIT_AUTHOR_EMAIL": "case@example.invalid", "GIT_COMMITTER_NAME": "case", "GIT_COMMITTER_EMAIL": "case@example.invalid"}


def _git(repo: pathlib.Path, *args: str) -> None:
    import os
    import subprocess

    subprocess.run(["git", *args], cwd=repo, env={**os.environ, **GIT_ENV}, check=True, capture_output=True)


def verdict(report: dict, watched: tuple[str, ...] = WATCHED) -> tuple[int, list[tuple[str, str, str]], list[str], list[str]]:
    """(exit code, watched findings as (rule, severity, reasons), error codes, notice codes) of a JSON report; the reasons are
    those a SW-SKL-041 or SW-SKL-042 evidence names (`reason B: ...`, `reasons a, c1: ...`), "" for other rules."""
    findings: list[tuple[str, str, str]] = []
    errors: list[str] = []
    notices: list[str] = []

    def walk(node: object, key: str = "") -> None:
        if isinstance(node, dict):
            if "rule_id" in node and "severity" in node and key not in ("rules",):
                if node["rule_id"] in watched:
                    found = _REASONS.match(str(node.get("evidence") or "")) if node["rule_id"] in ("SW-SKL-041", "SW-SKL-042") else None
                    reasons = ",".join(r.strip() for r in found.group(1).split(",")) if found else ""
                    findings.append((node["rule_id"], node["severity"], reasons))
                return
            for name, value in node.items():
                if name in ("errors", "notices") and isinstance(value, list):
                    for item in value:
                        if isinstance(item, dict) and "code" in item:
                            code = item["code"]
                            limit = re.search(r"\(limit (\w+)\)", str(item.get("message", "")))
                            if name == "errors" and limit:
                                code = f"{code}/{limit.group(1)}"
                            (errors if name == "errors" else notices).append(code)
                else:
                    walk(value, name)
        elif isinstance(node, list):
            for value in node:
                walk(value, key)

    walk({"findings": report.get("findings", []), "errors": report.get("errors", []), "notices": report.get("notices", [])})
    return int(report.get("exit_code", -1)), sorted(findings), sorted(errors), sorted(notices)


def _findings_match(expected: tuple[tuple[str, str, str | None], ...], got: list[tuple[str, str, str]]) -> bool:
    """Every finding expected and no other: rule and severity, and the reasons where the case pins them."""
    left = list(got)
    for rule, severity, reasons in sorted(expected, key=lambda f: f[2] is None):  # pinned reasons first
        for index, (g_rule, g_severity, g_reasons) in enumerate(left):
            if g_rule == rule and g_severity == severity and (reasons is None or reasons == g_reasons):
                del left[index]
                break
        else:
            return False
    return not left


def matches(case: Case, got: tuple[int, list[tuple[str, str, str]], list[str], list[str]]) -> bool:
    exit_code, findings, errors, notices = got
    return (exit_code == case.exit and _findings_match(case.findings, findings) and errors == sorted(case.errors)
            and all(n in notices for n in case.notices) and not any(n in notices for n in case.absent))


def show(got: tuple[int, list[tuple[str, str, str]], list[str], list[str]]) -> str:
    """A verdict in the case file's own `expect:` spelling (notices left out)."""
    exit_code, findings, errors, _ = got
    parts = [f"exit {exit_code}", *(f"{r} {s}" + (f" [{why}]" if why else "") for r, s, why in findings),
             *(f"error {e}" for e in errors)]
    return "; ".join(parts) if findings else "; ".join([*parts, "none"])


# the variables that point the user scan at a profile other than `HOME`'s (as tests/cli/homes.py); every case runs without them
USER_VARIABLES = ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "COPILOT_HOME", "XDG_CONFIG_HOME", "APPDATA", "CLAUDE_CODE_PLUGIN_CACHE_DIR")
SCAN_FLAGS = ("--format", "json", "--no-probe", "--no-osv", "--no-telemetry", "--no-invite", "--no-upload", "--quiet")
# `scan --user` refuses the OSV flags (it never queries OSV), so the user layout runs without `--no-osv`
USER_SCAN_FLAGS = tuple(flag for flag in SCAN_FLAGS if flag != "--no-osv")
