"""`spellwarden scan --analyze` (Phase 4 batch B spec 11.3): after the rules, each skill's text files go to the
model endpoint the user names (`model_client.py`), and the report gains one `analysis` entry per skill (the fields of spec
6.4) and the notice `model_assisted`. Since P5-2 a reply whose first fault breaks the format (`analyzer.should_retry`) is asked
once more with a fresh nonce (`analyzer.retry_request`) at `analyzer.RETRY_TEMPERATURE`, once at most, so a skill costs at most
two calls; the entry then holds `retry_reason`, and the notice counts the skills asked once more. An endpoint error is never
retried. Since 1.37.0 (P6-7) the instruction files, the hook commands and, under `--probe`, the texts of each MCP server are items
of their own (`analysis_items.py`), each with an entry that names its `kind`; an entry without `kind` is a skill's, as before. An
entry is `measured` when the rates of its own kind were measured on its model (`measured_members`). Imported only under
`--analyze`, so a scan without it builds no request and imports no module of the model client. With `AnalyzeOptions.form` `short`
each skill is reviewed in small requests instead (`analysis_short.py`, `spellwarden_scan.short_review`); every other item is sent
as above in either form.

Advisory everywhere (owner decision idea:Q4): an analysis is never a finding, and its verdicts never change the exit code, a
rule count or a `--fail-on` outcome. Since 2.0.0 a skill's entry holds `overall`, the model's judgement of the whole, which
can raise the verdict on the skill in the report (`verdict.with_the_model`), as can a review that the model's own safety
check ended (`refused`). A skill the analyzer could not read whole (past `--analyze-max-bytes`, or a script that is not text)
is `incomplete` with its limit, what the model said of the rest and the notice `analysis_incomplete`;
whether that also makes the scan incomplete is decided by `incomplete_analysis_is_scan_error` alone (spec:Q4, D23).

An answer the endpoint cut (P6-7): one that stopped at the output limit and fails a check is `no_verdict` with the reason
`answer_cut`, and one to a prompt the endpoint read in part is `no_verdict` with `prompt_cut`, whatever it says: a model that did
not see the whole prompt judged something else. An endpoint that reports neither is judged by the checks alone, as before.

The cache (`--analyze-cache DIR`) holds analysed results only, one JSON file per package hash (for another kind, the hash of the
texts sent), analyzer version (which names the kind) and model;
it never holds the key, a request or an answer's text. A cache file that cannot be read is analysed again, and a directory
that cannot be written is said in the notice `model_assisted`: neither ends the scan."""
from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import posixpath
import tempfile
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field

from spellwarden_scan import analyzer, short_review
from spellwarden_scan.evidence import mask_credentials, mask_name
from spellwarden_scan.identity import LinkRefused, package_files, package_sha256
from spellwarden_scan.package import TEXT_MAX

from spellwarden_cli import analysis_items, skill_identity
from spellwarden_cli.analysis_items import AnalysisItem
from spellwarden_cli.discover import Discovery, SkillPackage
from spellwarden_cli.files import FILE_MAX
from spellwarden_cli.output.text import analysis_label, analysis_unrated
from spellwarden_cli.report import Notice, ProbeReport, ReportFinding
from spellwarden_cli.secret import Secret

ANALYZER_GUIDE_URL = ("https://spellwarden.ai/docs/model-assisted-analyzer?utm_source=scanner&utm_medium=cli"
                      "&utm_campaign=analyzer")
WAY = "endpoint"  # spec 6.4 `way`: the user's own endpoint (the hosted product's ways are `credits` and `gateway`)
CACHE_VERSION = 2  # 2.0.0: `overall` beside the categories of a skill
ENDPOINT_REASONS = ("endpoint_error", "answer_cut", "prompt_cut", "refused")  # the reasons beside `analyzer.REPLY_REASONS`
# and those of an item of another kind: nothing of it could be read, or its content raised an error
ITEM_REASONS = ("not_read", "item_failed")
LOCAL_GUIDE = "the section \"A local model without an account\" of docs/analyzer.md"
# The kinds as the notice counts them: one, and several.
KIND_WORDS = {"instructions": ("instruction file", "instruction files"), "hooks": ("hooks file", "hooks files"),
              "mcp-server": ("MCP server", "MCP servers")}
# A local server (Ollama) drops the middle of a prompt that does not fit its context window and answers without an error; its
# count is then that of what it kept. Ollama keeps the first `num_keep` tokens (4 of them, 5 with a token that starts the text)
# and half of the rest, `num_ctx - (num_ctx - num_keep) / 2`, so 32,770 or 32,771 of a window of 65,536; another server, and an
# older Ollama, fill the window. The windows are the powers of two from 2,048 to 1,048,576 tokens.
_CUT_COUNTS = frozenset(count for power in range(11, 21) for count in (2**power, 2**(power - 1) + 2, 2**(power - 1) + 3))


def incomplete_analysis_is_scan_error(limit_code: str) -> bool:
    """spec:Q4 and D23: when a skill is past the analyzer's bound (`too_large`) or holds a file that is not text (`not_text`),
    only the analysis is incomplete; the scan's errors, and so its exit code, are unchanged. The other answer (exit 2) is
    `return True` here, with its test (tests/cli/test_analyze_command.py) and docs/limits.md."""
    if limit_code not in analyzer.LIMIT_CODES:
        raise ValueError(f"not a limit of the analyzer: {limit_code!r}")
    return False


@dataclass(frozen=True)
class AnalyzeOptions:
    """The flags of `--analyze` (spec 11.3); `key` is SPELLWARDEN_MODEL_KEY, None when unset. `form` is the form of the review of
    the skills, one of `analyzer.FORMS`, always as the user chose it, and `variant` the prompt of the short one."""
    endpoint: str
    model: str
    key: Secret | None = field(default=None, repr=False)
    max_bytes: int = analyzer.ANALYZER_MAX_BYTES
    cache_dir: str | None = None
    form: str = analyzer.NORMAL_FORM
    variant: str = short_review.DEFAULT_VARIANT


def _root(skill: SkillPackage) -> str:
    return "" if skill.path == "." else skill.path


def _package_hash(skill: SkillPackage) -> str | None:
    identified = package_files(skill.engine_files(), _root(skill), skill.nested)
    return None if identified.unhashable else package_sha256(identified.files)


def _reported_identity(found: Discovery, skill: SkillPackage) -> str | None:
    """1.30.1 (engine 1.30.1 spec 5.1.9): the `package_sha256` an `analysis` entry reports, the identity the registry holds with
    each accepted directory link folded in (the value `connected.registry.items[].identity` shows); None when a link cannot be
    hashed. The cache key stays `_package_hash`: for a skill without such a link the two are equal."""
    try:
        return skill_identity.skill_hashes(found, skill).package_sha256
    except LinkRefused:
        return None


def _cache_key(skill: SkillPackage, package_hash: str | None) -> str | None:
    """The hash a skill's cache file is keyed by: the package's, or, when a file's name is masked in the request (1.37.0), one of
    its own, because that request is not the one an earlier result answered."""
    if package_hash is None or all(mask_name(path) == path for path in skill.files):
        return package_hash
    return hashlib.sha256(f"{package_hash}\nnames masked".encode()).hexdigest()


def cache_path(cache_dir: str, package_hash: str, model: str, version: str = analyzer.ANALYZER_VERSION) -> str:
    """Spec 11.3: the cache file of one package hash, analyzer version and model. `version` is `analyzer.kind_version` of the
    kind, which holds the kind's name, so two kinds never share a file."""
    digest = hashlib.sha256(f"{package_hash}\n{version}\n{model}".encode()).hexdigest()
    return os.path.join(cache_dir, f"{digest}.json")


def _read_cache(path: str, package_hash: str, model: str,
                version: str = analyzer.ANALYZER_VERSION) -> tuple[list[dict], dict | None] | None:
    """The cached categories and, of a skill, its `overall`; or None when there is no usable entry
    (absent, unreadable, or not this key's)."""
    try:
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle)
    except (OSError, ValueError, RecursionError):  # RecursionError: a file nested deeper than the JSON reader's stack
        return None
    if not isinstance(document, dict) or (document.get("cache"), document.get("package_sha256"), document.get(
            "analyzer_version"), document.get("model")) != (CACHE_VERSION, package_hash, version, model):
        return None
    categories = document.get("categories")
    if (not isinstance(categories, list) or not all(_cached_category(entry) for entry in categories)
            or [entry["id"] for entry in categories] != list(analyzer.CATEGORIES)):
        return None
    overall = document.get("overall")
    if not _cached_overall(overall) if version == analyzer.ANALYZER_VERSION else overall is not None:
        return None
    return categories, overall


def _cached_overall(entry: object) -> bool:
    """An `overall` as `Overall.to_dict()` wrote it, held to the same bounds as a category."""
    return (isinstance(entry, dict) and set(entry) == {"verdict", "confidence", "summary"}
            and entry["verdict"] in analyzer.OVERALL and entry["confidence"] in analyzer.CONFIDENCE
            and _kept_text(entry["summary"], analyzer.SUMMARY_MAX))


_CACHED_KEYS = frozenset({"id", "verdict", "confidence", "summary", "spans", "spans_left_out"})
_SPAN_KEYS = frozenset({"path", "line", "text"})


def _cached_category(entry: object) -> bool:
    """A category as `CategoryVerdict.to_dict()` wrote it; anything else makes the cache file unusable (it is re-analysed).
    A cache file is trusted no more than an answer (r0:F4): the summary, the spans and their count must be within the caps
    `parse_reply` applies, and masking the summary or a span with `mask_credentials` must change nothing."""
    return (isinstance(entry, dict) and set(entry) - {"lowered_from"} == _CACHED_KEYS and _cached_lowering(entry)
            and entry["verdict"] in analyzer.VERDICTS
            and entry["confidence"] in analyzer.CONFIDENCE and _kept_text(entry["summary"], analyzer.SUMMARY_MAX)
            and type(entry["spans_left_out"]) is int and entry["spans_left_out"] >= 0 and isinstance(entry["spans"], list)
            and len(entry["spans"]) <= analyzer.MAX_SPANS
            and all(isinstance(span, dict) and set(span) == _SPAN_KEYS and isinstance(span["path"], str)
                    and type(span["line"]) is int and span["line"] >= 1 and _kept_text(span["text"], analyzer.SPAN_MAX)
                    for span in entry["spans"]))


def _cached_lowering(entry: dict) -> bool:
    """`lowered_from` as `parse_reply` gives it: only on an issue that says what a server can do, and only down to low."""
    return "lowered_from" not in entry or (entry["lowered_from"] in ("medium", "high") and entry["confidence"] == "low"
                                           and entry["verdict"] == "issue" and entry["id"] in analyzer.ABILITIES)


def _kept_text(text: object, limit: int) -> bool:
    return isinstance(text, str) and len(text) <= limit and mask_credentials(text) == text


def _write_cache(path: str, package_hash: str, model: str, categories: list[dict],
                 version: str = analyzer.ANALYZER_VERSION, overall: dict | None = None) -> bool:
    """Keeps one result of the normal form; False when it cannot be written."""
    return _write_document(path, {"cache": CACHE_VERSION, "package_sha256": package_hash, "analyzer_version": version,
                                  "model": model, "categories": categories, "overall": overall})


def _write_document(path: str, document: dict) -> bool:
    """Writes a cache file through a temporary file in its directory; False when the directory or the file cannot be
    written. A cache that cannot be kept never ends the scan (advisory, spec 11.3): the notice `model_assisted` says so."""
    name = None
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        handle = tempfile.NamedTemporaryFile(dir=os.path.dirname(path), prefix=".spellwarden-", delete=False)
        name = handle.name
        with handle:
            handle.write(json.dumps(document, sort_keys=True, ensure_ascii=True).encode("utf-8"))
        os.replace(name, path)
        return True
    except OSError:
        return False
    finally:
        if name is not None and os.path.exists(name):  # the temporary file of a write that did not finish
            try:
                os.unlink(name)
            except OSError:
                pass


def _entry(skill: SkillPackage, package_hash: str | None, options: AnalyzeOptions, status: str, **extra) -> dict:
    entry = {"skill": skill.path, "skill_file": skill.as_written(skill.engine_key()), "status": status,
             "package_sha256": package_hash, "analyzer_version": analyzer.kind_version(analyzer.SKILL_KIND, options.form),
             "model": options.model, **measured_members(options.model, form=options.form, variant=options.variant),
             "way": WAY, "run_id": None, "finished_at": None, "cached": False, "categories": []}
    entry.update(extra)
    return entry


def measured_members(model: str, *, kind: str = analyzer.SKILL_KIND, form: str = analyzer.NORMAL_FORM,
                     variant: str | None = None) -> dict:
    """The entry's members `measured`, whether the published rates of this kind, form and prompt variant hold for `model`, and
    `measured_on`, the model they were measured on by its display name (its key when it has none), else None."""
    key = analyzer.is_measured(model, kind, form, variant)
    rates = analyzer.measured_entry(model, kind, form, variant) or {}
    return {"measured": key is not None, "measured_on": rates.get("name", key)}


def _with_rules(categories: list[dict], found: dict[str, bool], skill: SkillPackage) -> list[dict]:
    """The categories as the report shows them: `rules_found` added, and a span of the request's SKILL.md named as the
    repository writes the skill file (a case variant such as `skill.md`, r0:F2). The cache keeps the request's names."""
    written = posixpath.basename(skill.variant) if skill.variant is not None else analyzer.SKILL_FILE

    def span(one: dict) -> dict:
        return {**one, "path": written} if one["path"] == analyzer.SKILL_FILE else one

    return [{**category, "spans": [span(one) for one in category["spans"]], "rules_found": found[category["id"]]}
            for category in categories]


IN_PART_NAMED = 5  # the files a notice names


def limit_message(limit: analyzer.NotAnalyzed) -> str:
    """The notice `analysis_incomplete` (spec 4.8): the limit and the way out."""
    if limit.code == "too_large":
        return (f"Not analysed: SKILL.md is {limit.bytes:,} bytes, more than the {limit.max:,} the analyzer reads. "
                "Split it, or raise the bound with --analyze-max-bytes.")
    return f"Not analysed: {limit.path} is not UTF-8 text, and the analyzer reads text files only."


def _unread(found: Discovery, skill: SkillPackage, errors: Sequence[Notice] = (),
            refused: Mapping[str, str] | None = None, text_limited: Collection[str] = (),
            time_limited: Collection[str] = (), content_limited: Mapping[str, str] | None = None) -> dict[str, str]:
    """The files that make the skill one the scan did not read whole (spec 4.8): each path relative to the skill, and why.
    First a file of any kind whose front matter the engine refused (`front_matter`: `refused`, from `run.engine_findings`,
    maps the skill to it): then no rule judged the package, so nothing of it may be shown as analysed. Else every file of the
    skill that the scan did not read: why is `link` (a member link that was not followed), `folder` (one to a folder whose files
    the scan reads at their own paths), `size`
    (a script over `FILE_MAX`, the scan's error `unreadable`, also listed in the file set's `too_large`) or `unread` (any other
    error `unreadable` of the run's `errors`, which discovery never held: an unresolved merge conflict under `--staged`, a
    file that cannot be stat'ed). `skill.engine_files()` leaves such a file out, so sending the rest would show content the
    user controls as analysed."""
    prefix = "" if skill.path == "." else f"{skill.path}/"
    if refused is not None and skill.path in refused:
        # 1.22.0 (review r0:F1): the engine refuses a package for a front matter past its limits or for a text file over its
        # read limit; the reason decides what the notice says. 1.24.0: or because the scan's time limit was reached.
        # 1.33.0 (skill recall spec 10.2, review r1 F23): or for a container or a cache it did not read (`content_limited`)
        why = ("time_limit" if skill.path in time_limited else "content_limit" if skill.path in (content_limited or {})
               else "text_limit" if skill.path in text_limited else "front_matter")
        return {refused[skill.path][len(prefix):]: why}
    links = set(skill.links)
    sized = {notice.path for notice in found.errors if notice.code == "unreadable"}
    if found.fileset is not None:
        sized.update(found.fileset.too_large)
    front_matter = set(refused.values()) if refused is not None else set()
    others = {notice.path for notice in errors if notice.code == "unreadable"} - sized - links - front_matter
    unread = {}
    for path in sorted(sized | links | others):
        if not path.startswith(prefix) or any(path.startswith(f"{nested}/") for nested in skill.nested):
            continue
        relative = path[len(prefix):]
        folder = path in skill.directories and not analyzer.selects(relative, path, skill.executable)
        unread[relative] = "folder" if folder else "link" if path in links else "unread" if path in others else "size"
    return unread


# 2.0.0: why the message names a file that the scan did not read
_UNREAD_WORDS = {"folder": analyzer.ELSEWHERE,
                 "link": "a symbolic link that was not followed", "size": f"larger than {FILE_MAX // 2**20} MiB, not read",
                 "unread": "not read"}


def in_part_message(request: analyzer.AnalyzerRequest) -> str:
    """2.0.0: the notice `analysis_incomplete` of a skill of which the model read a part."""
    names = ", ".join(f"{path} ({why})" for path, why in request.in_part[:IN_PART_NAMED])
    more = f" and {len(request.in_part) - IN_PART_NAMED} more" if len(request.in_part) > IN_PART_NAMED else ""
    return (f"Analysed in part: the model did not read, or not in full, {names}{more}, so its review never says that the skill "
            "is clean. "
            f"The pages and scripts are {request.whole_bytes:,} bytes and the analyzer reads {request.max_bytes:,}: split the "
            "skill, raise the bound with --analyze-max-bytes, or fix what kept a file from being read.")


def _unread_message(relative: str, why: str, limit: str | None = None) -> str:
    """The notice `analysis_incomplete` of a file the scan did not read: what it is and the way out. `limit` names the
    `ContentLimit` of a `content_limit` (1.33.0)."""
    if why == "content_limit":
        return (f"Not analysed: {relative} is an archive, a document or compiled Python the rules could not read (limit "
                f"{limit}; its error `unreadable` says why), so the rules did not judge the skill and the analyzer cannot read "
                "it whole. Fix what that error names, or leave the file out of the skill.")
    if why == "front_matter":
        return (f"Not analysed: the front matter of {relative} is past a limit of the scanner, so the rules did not judge the "
                "skill and the analyzer cannot read it whole. Make the front matter smaller, or leave the skill out.")
    if why == "time_limit":
        return ("Not analysed: the scan's time limit was reached before the rules judged the skill, so the analyzer cannot read "
                "it whole. Raise --time-limit, or leave the skill out.")
    if why == "text_limit":
        return (f"Not analysed: {relative} is a text file over the {TEXT_MAX // 2**20} MiB the rules read, so the rules did not "
                "judge the skill and the analyzer cannot read it whole. Make the file smaller, or leave it out of the skill.")
    if why == "unread":
        return (f"Not analysed: {relative} was not read by the scan (its error `unreadable` says why), so the analyzer cannot "
                "read the skill whole. Fix what that error names, or leave the file out of the skill.")
    if why == "link":
        return (f"Not analysed: {relative} is a symbolic link the scan did not follow, so the analyzer cannot read the skill "
                "whole. Replace the link with the file it leads to.")
    return (f"Not analysed: {relative} is larger than {FILE_MAX // 2**20} MiB and was not read, so the analyzer cannot read "
            "the skill whole. Make the file smaller, or leave it out of the skill.")


def analyse(found: Discovery, findings: Sequence[ReportFinding], options: AnalyzeOptions, notices: list[Notice],
            errors: list[Notice], *, client_factory: Callable[[AnalyzeOptions], object] | None = None,
            refused: Mapping[str, str] | None = None, text_limited: Collection[str] = (),
            time_limited: Collection[str] = (), content_limited: Mapping[str, str] | None = None,
            probes: Sequence[ProbeReport] = ()) -> tuple[dict, ...]:
    """One `analysis` entry per skill, in path order, then one per item of `analysis_items.items` (1.37.0; `probes` are the
    run's). It appends `analysis_incomplete` notices (or errors, by `incomplete_analysis_is_scan_error`) and the one
    `model_assisted` notice. `findings` are the scan's, after the baseline:
    a category whose rules have an open finding in the skill carries `rules_found: true`. `refused` is `run.engine_findings`'s
    map of the packages whose front matter it refused: such a skill is `incomplete` and nothing is sent for it.
    `content_limited` (1.33.0) maps the refused packages whose container or cache the engine did not read to the limit."""
    if client_factory is None:
        from spellwarden_cli import model_client  # here: only a scan with --analyze imports the network module

        def client_factory(opts: AnalyzeOptions):
            return model_client.ModelClient(opts.endpoint, opts.model, opts.key)

    if options.form == analyzer.SHORT_FORM:
        from spellwarden_cli import analysis_short  # here: only a review in the short form imports it

    client = client_factory(options)
    open_ids: dict[str, set[str]] = {}
    open_rows: dict[str, list[ReportFinding]] = {}
    for item in findings:
        if not item.suppressed:
            open_ids.setdefault(item.item, set()).add(item.finding.rule_id)
            open_rows.setdefault(item.item, []).append(item)
    entries: list[dict] = []
    unwritten: list[str] = []  # the skills whose result the cache directory could not keep
    for skill in sorted(found.skills, key=lambda one: one.path):
        package_hash = _cache_key(skill, _package_hash(skill))
        reported = _reported_identity(found, skill)  # what the entry says
        rules = analyzer.rules_found(open_ids.get(skill.path, ()))
        unread = _unread(found, skill, errors, refused, text_limited, time_limited, content_limited)
        if options.form == analyzer.SHORT_FORM:
            entries.append(analysis_short.entry(skill, open_rows.get(skill.path, ()), unread, options, client, rules, notices,
                                                errors, unwritten, reported=reported,
                                                content_limit=(content_limited or {}).get(skill.path)))
            continue
        # before the cache and the request: nothing is sent for a skill the rules did not judge or whose skill file was not read
        first = next((one for one in unread.items() if one[1] not in _UNREAD_WORDS or one[0].casefold() == "skill.md"), None)
        if first is not None:
            prefix = "" if skill.path == "." else f"{skill.path}/"
            # a file whose front matter was refused was read, so its size is known; a file over the size limit or a link not
            # followed is 10 MiB or more; any other file not read has no size known, so none is given
            read = skill.files.get(prefix + first[0], skill.caches.get(prefix + first[0], b""))
            size = (len(read) if first[1] in ("front_matter", "text_limit", "content_limit")
                    else None if first[1] in ("unread", "time_limit") else FILE_MAX)
            limit = analyzer.NotAnalyzed("too_large", bytes=size, max=options.max_bytes, path=first[0])
            notice = Notice("analysis_incomplete", skill.path,
                            _unread_message(*first, (content_limited or {}).get(skill.path)))
            (errors if incomplete_analysis_is_scan_error(limit.code) else notices).append(notice)
            entries.append(_entry(skill, reported, options, "incomplete", limit=limit.to_dict()))
            continue
        request = analyzer.build_request(skill.engine_files(), root=_root(skill), max_bytes=options.max_bytes, in_part=True,
                                         executable_paths=skill.engine_executable(),
                                         unread={path: _UNREAD_WORDS[why] for path, why in unread.items()})
        if isinstance(request, analyzer.NotAnalyzed):
            notice = Notice("analysis_incomplete", skill.path, limit_message(request))
            (errors if incomplete_analysis_is_scan_error(request.code) else notices).append(notice)
            entries.append(_entry(skill, reported, options, "incomplete", limit=request.to_dict()))
            continue
        told = request.files_not_sent()
        if request.in_part:  # 2.0.0: what was read is judged, and nothing says that the skill was. Such a result is not kept
            limit = _limit_of(request)
            (errors if incomplete_analysis_is_scan_error(limit.code) else notices).append(
                Notice("analysis_incomplete", skill.path, in_part_message(request)))
            entry = _call(skill, None, options, client, request, rules, None, unwritten, reported=reported)
            status = "incomplete" if entry["status"] == "analyzed" else entry["status"]
            entries.append({**entry, "status": status, "limit": limit.to_dict(), **told})
            continue
        # the files of the package alone do not say which data files are left out: that depends on the bound and on the scan
        varying = [one for one in request.not_sent if one[1] not in (analyzer.NOT_TEXT, analyzer.ELSEWHERE)]
        if package_hash is not None and varying:
            package_hash = hashlib.sha256(json.dumps([package_hash, varying]).encode()).hexdigest()
        cached_path = cache_path(options.cache_dir, package_hash, options.model) if options.cache_dir and package_hash else None
        cached = _read_cache(cached_path, package_hash, options.model) if cached_path else None
        if cached is not None:
            entries.append(_entry(skill, reported, options, "analyzed", cached=True, overall=cached[1],
                                  categories=_with_rules(cached[0], rules, skill), **told))
            continue
        entries.append({**_call(skill, package_hash, options, client, request, rules, cached_path, unwritten, reported=reported),
                        **told})
    for item in analysis_items.items(found, probes, refused or {}, options.max_bytes):
        rules = analyzer.rules_found(open_ids.get(item.item, ()), item.kind)
        said = (len(notices), len(errors))
        try:
            entry = _item_entry(item, options, client, rules, notices, errors, unwritten)
        except Exception as error:  # noqa: BLE001 -- a repository's or a server's content: it never loses the scan's findings
            del notices[said[0]:], errors[said[1]:]
            entry = _item_failed(item, options, type(error).__name__, notices)
        entries.append(entry)
    notices.append(summary_notice(entries, options, cache_unwritable=bool(unwritten)))
    return tuple(entries)


def _limit_of(request: analyzer.AnalyzerRequest) -> analyzer.NotAnalyzed:
    """The limit that kept the first file from the model; a file past the scan's own bound has that size at least."""
    limit = request.limit()
    size = FILE_MAX if request.in_part[0][1] in (_UNREAD_WORDS["size"], _UNREAD_WORDS["link"]) else limit.bytes
    return dataclasses.replace(limit, bytes=size)


def _item_members(item: AnalysisItem, options: AnalyzeOptions) -> dict:
    """The members of every entry of an item that is no skill, before its status."""
    return {"kind": item.kind, "item": item.item, "skill": "", "location": {"path": item.path, "line": item.line}, "status": "",
            "package_sha256": None, "content_sha256": None, "analyzer_version": analyzer.kind_version(item.kind),
            "model": options.model, **measured_members(options.model, kind=item.kind), "way": WAY, "run_id": None,
            "finished_at": None, "cached": False, "categories": [],
            **{name: list(value) if isinstance(value, list) else value for name, value in item.extra.items()}}


def _failed_notice(name: str, error: str) -> Notice:
    """The notice of an item whose content raised `error`: the type of the error only, because its text can hold the content."""
    return Notice("analysis_incomplete", name,
                  f"Not analysed: the analyzer failed on this item ({error}). The scan's findings do not depend on it. "
                  "Please report it: https://github.com/spellwarden-ai/spellwarden/issues")


def _item_failed(item: AnalysisItem, options: AnalyzeOptions, error: str, notices: list[Notice]) -> dict:
    """The entry of an item whose content raised `error`, and its notice."""
    notices.append(_failed_notice(item.item, error))
    return {**_item_members(item, options), "status": "not_analyzed", "reason": "item_failed"}


def _item_entry(item: AnalysisItem, options: AnalyzeOptions, client, rules: dict[str, bool], notices: list[Notice],
                errors: list[Notice], unwritten: list[str]) -> dict:
    """P6-7: the `analysis` entry of an item that is no skill. `skill` is the empty string, which names no skill (a skill at the
    scan root is "."), so a reader that knows skills only cannot take it for one. A limit reached in what
    a remote server sent is a notice whatever `incomplete_analysis_is_scan_error` answers (docs/limits.md)."""
    version = analyzer.kind_version(item.kind)
    entry = _item_members(item, options)

    def incomplete(limit: analyzer.NotAnalyzed, message: str) -> dict:
        stops = not item.remote and incomplete_analysis_is_scan_error(limit.code)
        (errors if stops else notices).append(Notice("analysis_incomplete", item.item, message))
        return {**entry, "status": "incomplete", "limit": limit.to_dict()}

    def placed(categories: list[dict]) -> list[dict]:
        return [{**category, "spans": [item.placed(span) for span in category["spans"]], "rules_found": rules[category["id"]]}
                for category in categories]

    if item.failed is not None:
        return _item_failed(item, options, item.failed, notices)
    if item.unread is not None:
        return incomplete(*item.unread)
    if item.nothing:
        return {**entry, "status": "not_analyzed", "reason": "not_read"}
    request = analyzer.build_item_request(item.kind, item.texts, max_bytes=options.max_bytes)
    if isinstance(request, analyzer.NotAnalyzed):
        if request.path is not None:
            request = dataclasses.replace(request, path=item.path_of(request.path))
        return incomplete(request, item_limit_message(item, request))
    sent = [item.kind, request.files, *([request.paths] if request.paths else [])]  # two names can be masked to one
    content_hash = hashlib.sha256(json.dumps(sent, ensure_ascii=True).encode()).hexdigest()
    entry["content_sha256"] = content_hash
    cached_path = cache_path(options.cache_dir, content_hash, options.model, version) if options.cache_dir else None
    cached = _read_cache(cached_path, content_hash, options.model, version) if cached_path else None
    if cached is not None:
        return {**entry, "status": "analyzed", "cached": True, "categories": placed(cached[0])}
    status, categories, told = _ask(client, request, options)
    if status == "analyzed" and cached_path is not None and not _write_cache(cached_path, content_hash, options.model, categories,
                                                                            version):
        unwritten.append(item.item)
    return {**entry, "status": status, "categories": placed(categories), **told}


def item_limit_message(item: AnalysisItem, limit: analyzer.NotAnalyzed) -> str:
    """The notice `analysis_incomplete` of an item past the bound or not text: the limit and the way out."""
    if limit.code == "not_text":
        what = ("make it UTF-8 text" if limit.path == item.path else
                "make it UTF-8 text, or have the hook run a script that is")
        return f"Not analysed: {limit.path} is not UTF-8 text, and the analyzer reads text files only. The way out: {what}."
    bound = f"more than the {limit.max:,} the analyzer reads"
    if item.remote:
        return (f"Not analysed: the server's instructions and descriptions are {limit.bytes:,} bytes, {bound}. Raise the bound "
                "with --analyze-max-bytes.")
    what, way = (("the file is", "Split the file") if item.kind == "instructions" else
                 ("the hook commands and the scripts they run are", "Split the scripts"))
    return f"Not analysed: {what} {limit.bytes:,} bytes, {bound}. {way}, or raise the bound with --analyze-max-bytes."


def prompt_was_cut(request: analyzer.AnalyzerRequest, prompt_tokens: int | None, window: int | None = None) -> bool:
    """P6-7: whether the endpoint's own count says it read less than it was sent: fewer tokens than half the words of the prompt
    (a tokenizer gives a word at least one token; the half leaves room for one that joins words), or exactly what a server keeps
    of a prompt over a common context window (`_CUT_COUNTS`). With the `window` known (`scripts/measure_analyzer.py --context`;
    the command is not told it), a count that does not fit it with the whole answer is one too. A cut this cannot see, such as a
    small one at a window of another size, is why the README's recipe sets the window. A wrong alarm (a whole prompt of exactly
    such a size, or an endpoint that counts something else) ends in no verdict, never in a clean one. No count: nothing is known,
    so nothing is refused."""
    if prompt_tokens is None:
        return False
    words = len(request.system.split()) + len(request.user.split())
    return (prompt_tokens < words / 2 or prompt_tokens in _CUT_COUNTS
            or (window is not None and prompt_tokens + analyzer.ANALYZER_MAX_TOKENS > window))


def _call(skill: SkillPackage, package_hash: str | None, options: AnalyzeOptions, client, request: analyzer.AnalyzerRequest,
          rules: dict[str, bool], cached_path: str | None, unwritten: list[str], *, reported: str | None) -> dict:
    """The model's answer for one skill: `package_hash` keys the cache, `reported` is the identity the entry names (1.30.1)."""
    status, categories, told = _ask(client, request, options)
    if status != "analyzed":
        return _entry(skill, reported, options, status, **told)
    if cached_path is not None and package_hash is not None:
        if not _write_cache(cached_path, package_hash, options.model, categories, overall=told.get("overall")):
            unwritten.append(skill.path)
    return _entry(skill, reported, options, "analyzed", categories=_with_rules(categories, rules, skill), **told)


def _ask(client, request: analyzer.AnalyzerRequest | short_review.ShortRequest, options: AnalyzeOptions, *,
         reader=analyzer) -> tuple[str, list[dict], dict]:
    """One request of any kind, and its one retry: the status, the categories of an analysed reply as `CategoryVerdict.to_dict()`
    writes them, and the entry's members that say why (`reason`, `endpoint`, `retry_reason`; the last one is there exactly when
    the model was asked twice). `reader` is the module of the request's form, which reads the reply (`parse_reply`) and makes the
    second request (`retry_request`). A form whose answers have no end that a cut would take away says so with
    `CUT_ANSWER_COUNTS = False`: of it no reply that stopped at the output limit counts, whatever its checks say."""
    from spellwarden_cli.model_client import ModelError

    cut_counts = getattr(reader, "CUT_ANSWER_COUNTS", True)
    retried: dict = {}  # P5-2: `retry_reason`, the first reply's reason, only when the analyzer asked once more
    for attempt in range(1 + analyzer.MAX_RETRIES):
        try:
            # review B1: the first call as measured. 2.0.0: the second one holds the model to the schema, where the endpoint can
            sampling = {"temperature": analyzer.RETRY_TEMPERATURE, "schema": request.schema} if attempt else {}
            reply = client.complete(request.system, request.user, max_tokens=analyzer.ANALYZER_MAX_TOKENS, **sampling)
        except ModelError as error:  # the endpoint's error is never retried
            endpoint = {"code": error.code, "status": error.status, "message": error.message}
            return "not_analyzed", [], {"reason": "endpoint_error", "endpoint": endpoint, **retried}
        if getattr(reply, "refused", False):  # 2.0.0: stopped by the endpoint's own safety check. It is not asked again
            return "no_verdict", [], {"reason": "refused", **retried}
        if prompt_was_cut(request, getattr(reply, "prompt_tokens", None)):  # asking again would cut the same prompt
            return "no_verdict", [], {"reason": "prompt_cut", **retried}
        stopped = getattr(reply, "stopped", False)
        if options.key is not None and options.key.value:  # a model that repeats the key: it never reaches a report or the cache
            reply = reply.replace(options.key.value, "***")
        result = reader.parse_reply(reply, request)
        void = stopped and not cut_counts
        # Every check of a cut answer is the measured one, its retry too: only the reason is said in plain words.
        reason = "answer_cut" if void or stopped and result.status != "analyzed" else result.reason
        if attempt == analyzer.MAX_RETRIES or not (void or analyzer.should_retry(result)):
            break
        retried = {"retry_reason": reason}
        request = reader.retry_request(request)
    if void or result.status != "analyzed":
        return "no_verdict", [], {"reason": reason, **retried}
    whole = {"overall": result.overall.to_dict()} if result.overall is not None else {}
    return "analyzed", [category.to_dict() for category in result.categories], {**whole, **retried}


def _counted(entries: Sequence[dict]) -> str:
    """What a group of entries gave, as in "1 category with an issue, 2 without a verdict"."""
    counts = {status: sum(1 for entry in entries if entry["status"] == status) for status in analyzer.STATUSES}
    issues = sum(1 for entry in entries for category in entry["categories"] if category["verdict"] == "issue")
    parts = [f"{issues} {'category' if issues == 1 else 'categories'} with an issue"]
    for status, words in (("no_verdict", "without a verdict"), ("incomplete", "not read whole"),
                          ("not_analyzed", "not analysed")):
        if counts[status]:
            parts.append(f"{counts[status]} {words}")
    retried = sum(1 for entry in entries if entry.get("retry_reason") is not None)  # P5-2 review B5: a second call each
    if retried:
        parts.append(f"{retried} asked once more")
    return ", ".join(parts)


def summary_notice(entries: Sequence[dict], options: AnalyzeOptions, *, cache_unwritable: bool = False) -> Notice:
    """The notice `model_assisted` (spec 11.3, 4.10): what was analysed by which model, how many skills were asked once more
    (P5-2), that it is advisory, the measured label and the guide; with `cache_unwritable`, that the directory of
    `--analyze-cache` could not be written. The other kinds (1.37.0) have a sentence of their own, which names the ones
    without a published rate and, for a kind with one, says why this model's results are not measured; so have the
    prompts and answers the endpoint cut, with the way out. In the short form it names the form, its version and variant, says how
    many calls the skills took, and that the other kinds were reviewed in the normal form."""
    skills = [entry for entry in entries if "kind" not in entry]
    label = analyzer.measured_label(options.model, form=options.form, variant=options.variant)
    short = options.form == analyzer.SHORT_FORM
    name, calls = options.model, ""
    if short:
        name += f", short form {analyzer.kind_version(analyzer.SKILL_KIND, options.form)}, variant {options.variant}"
        count = sum(entry["asked"]["calls"] for entry in skills)
        calls = f" in {count:,} {'call' if count == 1 else 'calls'}"

    def analysed(group: Sequence[dict]) -> int:
        return sum(1 for entry in group if entry["status"] == "analyzed")

    message = (f"Model-assisted analyzer ({name}): {analysed(skills)} of {len(skills)} skills analysed{calls}, "
               f"{_counted(skills)}. Advisory: its verdicts never change the exit code.")
    others = [entry for entry in entries if "kind" in entry]
    if others:
        groups = [(words, [entry for entry in others if entry["kind"] == kind]) for kind, words in KIND_WORDS.items()]
        message += (" Beside the skills: " + ", ".join(f"{analysed(group)} of {len(group)} {words[len(group) != 1]}"
                                                       for words, group in groups if group)
                    + f" analysed, {_counted(others)}.")
        if short:
            message += " The items beside the skills were reviewed in the normal form."
        if unrated := analysis_unrated({entry["kind"] for entry in others}):
            message += f" These results are {unrated}."
        for _, group in groups:  # one label for each kind: every entry of a scan has the same model
            if group and (unlike := analysis_label(group[0])):
                message += f" {unlike}"
    reasons = [entry.get("reason") for entry in entries]
    if "prompt_cut" in reasons:
        message += (f" The endpoint read only part of {reasons.count('prompt_cut')} of the prompts (prompt_cut): give the "
                    f"model a larger context window, as {LOCAL_GUIDE} does.")
    if "answer_cut" in reasons:
        message += (f" {reasons.count('answer_cut')} of the answers stopped at the output limit (answer_cut): run the scan "
                    "again, or make what is analysed smaller.")
    if cache_unwritable:
        message += " The directory of --analyze-cache could not be written, so results were not kept there."
    if label is not None:
        message += f" {label}"
    return Notice("model_assisted", "", f"{message} Guide: {ANALYZER_GUIDE_URL}")


__all__ = ["ANALYZER_GUIDE_URL", "ENDPOINT_REASONS", "ITEM_REASONS", "KIND_WORDS", "AnalyzeOptions", "analyse", "cache_path",
           "incomplete_analysis_is_scan_error", "item_limit_message", "limit_message", "prompt_was_cut", "summary_notice"]
