"""The short form of `spellwarden scan --analyze`: a skill and the open findings of its rules become the requests of
`spellwarden_scan.short_review`, which are sent one after another, and one entry of the report's `analysis`.

A marked place is where an open finding of a skill rule stands. The model is told what the rule looks for and is shown the lines
around it; how severe the finding is stays here. A review ends at the first part that is called malicious, since no later part
can change that, and at the first part whose call the endpoint failed.

What the model was not given is said and never looks like a pass: a review of a part of the skill is `incomplete` with its `limit`
and the notice `analysis_incomplete`, which names the way out, and so is a review of a skill with a file that the scan did not
read, because no rule marked a place in it. The notice says what the requests of the skill hold, whatever becomes of them. What
the model was given is in the entry: `asked` counts the requests that it had, and what stands in none of these as left out.

A kept result (`--analyze-cache`) is of a whole review and answers one question (`ShortReview.digest`). It is used only with the
form that a result of this review has, and with places that the requests it had show. A fault in reading one skill ends the
review of that skill only.

`analysis` is imported inside the functions, as every module does that is not itself behind `--analyze`."""
from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from spellwarden_scan import SEVERITY_RANK, analyzer, short_review
from spellwarden_scan.identity import package_files
from spellwarden_scan.scan import INSTRUCTION_SKIPPED_RULES
from spellwarden_scan.short_review import PartAnswer, Place, ShortRequest, ShortReview

from spellwarden_cli.discover import SkillPackage
from spellwarden_cli.files import FILE_MAX
from spellwarden_cli.report import Notice, ReportFinding

if TYPE_CHECKING:
    from spellwarden_cli.analysis import AnalyzeOptions

_SKILL_RULES = "SW-SKL-"
_CATEGORIES = frozenset(short_review.ATTACKS.values())  # those an answer can name
_CONFIDENCE = "medium"  # the one confidence of a result of this form, which asks for none


@dataclass(frozen=True)
class Prepared:
    """What is known of a skill before the first request. `review` holds its requests, None when nothing is sent; `limit` and
    `message` say why, or which part of the skill is in no request, and are both None for a whole review. `files` names the files
    of the skill."""
    review: ShortReview | None
    limit: analyzer.NotAnalyzed | None
    message: str | None
    files: frozenset[str]


# --- what is sent ----------------------------------------------------------------------------------------------------------

def _prefix(skill: SkillPackage) -> str:
    return "" if skill.path == "." else f"{skill.path}/"


def places_of(skill: SkillPackage, findings: Iterable[ReportFinding]) -> tuple[Place, ...]:
    """The marked places of the skill among `findings`, in their order: its open findings of the skill rules, but for the two
    rules about the fields of the front matter, which mark no step. A finding on a package, of an advisory or of an organisation's
    rule is none: its title is a judgement, or is not the scanner's own."""
    prefix = _prefix(skill)
    places = []
    for row in findings:
        finding, where = row.finding, row.finding.location
        if (row.item != skill.path or row.suppressed or not finding.rule_id.startswith(_SKILL_RULES)
                or finding.rule_id in INSTRUCTION_SKIPPED_RULES):
            continue
        path = analyzer.SKILL_FILE if where.path == skill.variant else where.path.removeprefix(prefix)
        line = where.line if where.member is None else None  # what stands in a member is on no line of the file itself
        places.append(Place(path, line, finding.title, finding.evidence, SEVERITY_RANK[finding.fail_severity()]))
    return tuple(places)


def _files_of(skill: SkillPackage, unread: Mapping[str, str]) -> frozenset[str]:
    """The files of the skill, those that the scan did not read among them."""
    from spellwarden_cli import analysis

    names = set(package_files(skill.engine_files(), analysis._root(skill), skill.nested).files)
    for path, why in unread.items():
        if why != "folder" and path not in ("", "."):  # the last two: the engine refused the skill and named no file of it
            names.add(analyzer.SKILL_FILE if _prefix(skill) + path == skill.variant else path)
    return frozenset(names)


def _not_judged(skill: SkillPackage, unread: Mapping[str, str], max_bytes: int,
                content_limit: str | None) -> tuple[analyzer.NotAnalyzed, str] | None:
    """The limit and the message of a skill the rules did not judge or whose skill file was not read, as in the normal form."""
    from spellwarden_cli import analysis

    first = next((one for one in unread.items() if one[1] not in analysis._UNREAD_WORDS or one[0].casefold() == "skill.md"), None)
    if first is None:
        return None
    path, why = first
    read = skill.files.get(_prefix(skill) + path, skill.caches.get(_prefix(skill) + path, b""))
    size = (len(read) if why in ("front_matter", "text_limit", "content_limit")
            else None if why in ("unread", "time_limit") else FILE_MAX)
    return (analyzer.NotAnalyzed("too_large", bytes=size, max=max_bytes, path=path),
            analysis._unread_message(path, why, content_limit))


def _nothing_sent(limit: analyzer.NotAnalyzed, max_bytes: int) -> str:
    """The message of a skill of which `build_requests` makes no request."""
    from spellwarden_cli import analysis

    if limit.code != "too_large":
        return analysis.limit_message(limit)
    if max_bytes < short_review.PART_MIN:
        return (f"Not analysed: the short form needs at least {short_review.PART_MIN:,} bytes for one request, and "
                f"--analyze-max-bytes is {max_bytes:,}. Raise --analyze-max-bytes.")
    return (f"Not analysed: SKILL.md is {limit.bytes:,} bytes, more than the {limit.max:,} the short form reads of one skill. "
            "Split it, or raise the bound with --analyze-max-bytes.")


def _left_out(review: ShortReview) -> str:
    """The message of a review that holds a part of the skill: what stands in its requests, and the way out of each limit. It is
    said before the first of them is sent, so it does not speak of what the model read."""
    from spellwarden_cli import analysis

    lines = review.page_lines - review.page_lines_left_out
    page = (f"lines 1 to {lines:,} of {review.page_lines:,} of SKILL.md" if lines or not review.page_lines
            else f"the start of line 1 of {review.page_lines:,} of SKILL.md")
    places = f" and {review.places - review.places_left_out:,} of {review.places:,} marked places" if review.places else ""
    count, over, cut = len(review.requests), review.places_over_bound, review.places_cut
    requests = f"{count:,} {'request' if count == 1 else 'requests'} of at most {review.part_bytes:,} bytes"
    said = [f"Not analysed whole (short form): {requests} {'holds' if count == 1 else 'hold'} {page}{places}."]
    if over:
        which, whose = ("place is", "its file is") if over == 1 else ("places are", "their files are")
        said.append(f"The lines of {over:,} marked {which} not among them: {whose} over the "
                    f"{short_review._READ_TIMES * review.max_bytes:,} bytes read for one skill.")
    if review.page_lines_left_out or review.places_left_out or review.files_over_bound or (
            cut and review.part_bytes < short_review.PART_BYTES):
        said.append("Raise the bound with --analyze-max-bytes, or split the skill.")
    if cut:
        said.append(f"{cut:,} marked {'place stands' if cut == 1 else 'places stand'} on a line that is too long to be sent "
                    "whole, so its middle is left out: break the line into shorter ones.")
    if short_review.SKILL_FILE in review.files_unread:
        said.append("Lines of SKILL.md itself could not be shown: save it as UTF-8 text whose lines end in a line feed.")
    if files := [path for path in review.files_unread if path != short_review.SKILL_FILE]:
        named = ", ".join(files[:analysis.IN_PART_NAMED])
        more = f" and {len(files) - analysis.IN_PART_NAMED:,} more" if len(files) > analysis.IN_PART_NAMED else ""
        said.append(f"The lines of the marked places in {named}{more} cannot be shown: save each such file as UTF-8 text whose "
                    "lines end in a line feed.")
    return " ".join(said)


def _not_read(unread: Mapping[str, str], max_bytes: int) -> tuple[analyzer.NotAnalyzed, str] | None:
    """The limit and the message of a skill with files that the scan did not read; None when there are none. A link to a folder
    whose files are read at their own place is no such file."""
    from spellwarden_cli import analysis

    files = [(path, why) for path, why in unread.items() if why != "folder"]
    if not files:
        return None
    path, why = files[0]
    named = ", ".join(f"{path} ({analysis._UNREAD_WORDS[why]})" for path, why in files[:analysis.IN_PART_NAMED])
    more = f" and {len(files) - analysis.IN_PART_NAMED:,} more" if len(files) > analysis.IN_PART_NAMED else ""
    return (analyzer.NotAnalyzed("too_large", bytes=None if why == "unread" else FILE_MAX, max=max_bytes, path=path),
            f"Not analysed whole (short form): the scan did not read {named}{more}, so no rule marked a place in them. Fix what "
            "kept them from being read, or leave them out of the skill.")


def prepare(skill: SkillPackage, findings: Iterable[ReportFinding], unread: Mapping[str, str], *, variant: str, max_bytes: int,
            content_limit: str | None = None) -> Prepared:
    """The requests of one skill, or why there are none, and what of the skill is in none of them. `unread` is what
    `analysis._unread` says of the skill; `content_limit` is named in the message of a skill whose archive, document or cache the
    rules could not read, and decides nothing."""
    from spellwarden_cli import analysis

    files = _files_of(skill, unread)
    stopped = _not_judged(skill, unread, max_bytes, content_limit)
    if stopped is not None:
        return Prepared(None, *stopped, files)
    review = short_review.build_requests({**skill.judged_files(), **skill.vendored}, places_of(skill, findings),
                                         root=analysis._root(skill), nested=skill.nested, variant=variant, max_bytes=max_bytes)
    if isinstance(review, analyzer.NotAnalyzed):
        return Prepared(None, review, _nothing_sent(review, max_bytes), files)
    said = []
    if (limit := review.limit()) is not None:
        said.append((limit, _left_out(review)))
    if (more := _not_read(unread, max_bytes)) is not None:
        said.append(more)
    return Prepared(review, said[0][0] if said else None, " ".join(message for _, message in said) or None, files)


def run_parts(review: ShortReview, ask: Callable[[ShortRequest], PartAnswer]) -> tuple[PartAnswer, ...]:
    """The answers to the requests of a review, asked in order, up to the first one that ends it."""
    answers = []
    for request in review.requests:
        answers.append(ask(request))
        if short_review.stops(answers[-1]):
            break
    return tuple(answers)


# --- the entry ---------------------------------------------------------------------------------------------------------------

def _given(answers: Sequence[PartAnswer]) -> int:
    """How many requests of a review the model had: those that the endpoint gave a reply to, if only to the first of two calls.
    They are the first ones, since a failed call ends the review."""
    return sum(answer.status != "not_analyzed" or answer.retry_reason is not None for answer in answers)


def members(options: AnalyzeOptions, *, files: frozenset[str] = frozenset(), review: ShortReview | None = None, given: int = 0,
            answered: int = 0, calls: int = 0) -> dict:
    """The members that an entry of the short form has beside those of every skill's. `files` are those of the skill, `given` the
    first parts that the model had, `answered` the parts with a verdict that counts, `calls` the times the client was asked. What
    stands in none of the parts given is counted as left out, whether it did not fit or the review ended before it."""
    asked = {"parts": 0, "parts_given": given, "answered": answered, "calls": calls, "places": 0, "places_left_out": 0,
             "places_without_lines": 0, "page_lines_left_out": 0, "files_not_shown": len(files)}
    if review is not None:
        had = review.up_to(given)
        asked.update(parts=len(review.requests), places=review.places, places_left_out=had.places_left_out,
                     places_without_lines=had.places_without_lines, page_lines_left_out=had.page_lines_left_out,
                     files_not_shown=len(files - had.files_shown()))
    return {"form": analyzer.SHORT_FORM, "variant": options.variant, "asked": asked}


def entry(skill: SkillPackage, findings: Sequence[ReportFinding], unread: Mapping[str, str], options: AnalyzeOptions, client,
          rules: dict[str, bool], notices: list[Notice], errors: list[Notice], unwritten: list[str], *, reported: str | None,
          content_limit: str | None = None) -> dict:
    """The `analysis` entry of one skill, whose open findings are `findings`. It appends what `analysis.analyse` appends. What a
    skill holds never ends the scan: a fault takes back what was said of this skill and gives it an entry that says so. That entry
    counts the calls that were made. No answer to them counts, so nothing of the skill is said to have been given."""
    from spellwarden_cli import analysis

    said = len(notices), len(errors), len(unwritten)
    counted = _Counted(client)
    try:
        return _reviewed(skill, findings, unread, options, counted, rules, notices, errors, unwritten, reported, content_limit)
    except Exception as error:  # noqa: BLE001 -- a repository's content: it never loses the scan's findings
        del notices[said[0]:], errors[said[1]:], unwritten[said[2]:]
        notices.append(analysis._failed_notice(skill.path, type(error).__name__))
        try:
            files = _files_of(skill, unread)
        except Exception:  # noqa: BLE001 -- the fault itself can be in the names of the files
            files = frozenset()
        return analysis._entry(skill, reported, options, "not_analyzed", reason="item_failed",
                               **members(options, files=files, review=counted.review, calls=counted.calls))


class _Counted:
    """The client of one review, with what an entry needs when an error ends the review: how many times the client was asked, and
    `review`, whose requests were being sent then."""

    def __init__(self, client) -> None:
        self._client, self.calls = client, 0
        self.review: ShortReview | None = None

    def complete(self, *args, **more):
        self.calls += 1
        return self._client.complete(*args, **more)


def _reviewed(skill: SkillPackage, findings: Sequence[ReportFinding], unread: Mapping[str, str], options: AnalyzeOptions,
              client: _Counted, rules: dict[str, bool], notices: list[Notice], errors: list[Notice], unwritten: list[str],
              reported: str | None, content_limit: str | None) -> dict:
    from spellwarden_cli import analysis

    prepared = prepare(skill, findings, unread, variant=options.variant, max_bytes=options.max_bytes, content_limit=content_limit)
    review, limit, files = prepared.review, prepared.limit, prepared.files
    if limit is not None:
        (errors if analysis.incomplete_analysis_is_scan_error(limit.code) else notices).append(
            Notice("analysis_incomplete", skill.path, prepared.message))
    if review is None:
        return analysis._entry(skill, reported, options, "incomplete", limit=limit.to_dict(), **members(options, files=files))
    path = key = None
    if options.cache_dir and limit is None:  # a review of a part of the skill is not kept, so there is none to look for
        key = _cache_key(review)
        path = analysis.cache_path(options.cache_dir, key, options.model, f"{_version()}/{options.variant}")
        kept = _read_cache(path, key, options, review)
        if kept is not None:
            categories, overall, answered = kept  # of a whole review, in which each part that was asked has an answer
            return analysis._entry(skill, reported, options, "analyzed", cached=True, overall=overall,
                                   categories=analysis._with_rules(categories, rules, skill),
                                   **members(options, files=files, review=review, given=answered, answered=answered))

    def ask(request: ShortRequest) -> PartAnswer:
        status, categories, told = analysis._ask(client, request, options, reader=short_review)
        return PartAnswer(status, reason=told.get("reason"), overall=told.get("overall"), categories=tuple(categories),
                          retry_reason=told.get("retry_reason"), endpoint=told.get("endpoint"),
                          calls=2 if "retry_reason" in told else 1)

    client.review = review
    answers = run_parts(review, ask)
    whole = short_review.combine(answers, limited=limit is not None)
    told = {"reason": whole.reason, "endpoint": whole.endpoint, "retry_reason": whole.retry_reason, "overall": whole.overall,
            "limit": limit.to_dict() if limit is not None else None}
    result = analysis._entry(skill, reported, options, whole.status,
                             categories=analysis._with_rules(list(whole.categories), rules, skill),
                             **{name: value for name, value in told.items() if value is not None},
                             **members(options, files=files, review=review, given=_given(answers), answered=whole.answered,
                                       calls=whole.calls))
    if whole.status == "analyzed" and path is not None:
        document = {**_cache_members(key, options), "categories": list(whole.categories), "overall": whole.overall,
                    "answered": whole.answered}
        if not analysis._write_document(path, document):
            unwritten.append(skill.path)
    return result


# --- what is kept --------------------------------------------------------------------------------------------------------------

def _version() -> str:
    return analyzer.kind_version(analyzer.SKILL_KIND, analyzer.SHORT_FORM)


def _cache_key(review: ShortReview) -> str:
    """The digest of the review; with files that were sent under another name than their own, a hash of it and of these names.
    The requests hold the names that were sent and a kept span the file's own, so of two skills with the same requests each has a
    file."""
    names = sorted({pair for request in review.requests for pair in request.paths})
    if not names:
        return review.digest
    return hashlib.sha256(json.dumps([review.digest, names], separators=(",", ":")).encode()).hexdigest()


def _cache_members(key: str, options: AnalyzeOptions) -> dict:
    """The members of a cache file that say which question it answers."""
    from spellwarden_cli import analysis

    return {"cache": analysis.CACHE_VERSION, "package_sha256": key, "analyzer_version": _version(), "model": options.model,
            "form": analyzer.SHORT_FORM, "variant": options.variant}


def _read_cache(path: str, key: str, options: AnalyzeOptions, review: ShortReview) -> tuple[list[dict], dict, int] | None:
    """The kept categories, the judgement of the whole and the number of parts that were answered; None where there is no file
    that this review can have given, so that the model is asked."""
    from spellwarden_cli import analysis

    try:
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle)
    except (OSError, ValueError, RecursionError):  # RecursionError: a file nested deeper than the JSON reader's stack
        return None
    asked = _cache_members(key, options)
    if (not isinstance(document, dict) or set(document) != {*asked, "categories", "overall", "answered"}
            or any(document[name] != value for name, value in asked.items())):
        return None
    categories, overall, answered = document["categories"], document["overall"], document["answered"]
    if not analysis._cached_overall(overall) or overall["confidence"] != _CONFIDENCE:
        return None
    parts = len(review.requests)
    if type(answered) is not int or not 1 <= answered <= parts or answered < parts and overall["verdict"] != analyzer.MALICIOUS:
        return None
    if not isinstance(categories, list) or not all(_kept_category(one) for one in categories):
        return None
    shown = _lines_shown(review.up_to(answered))  # a review that ended early quotes no line of a later request
    if (len({one["id"] for one in categories}) != len(categories)
            or any(one["verdict"] == "issue" for one in categories) != (overall["verdict"] != analyzer.ORDINARY)
            or any(span["line"] not in shown.get(span["path"], ()) for one in categories for span in one["spans"])):
        return None
    return categories, overall, answered


def _kept_category(entry: object) -> bool:
    """A category as a review of this form gives it: one that an answer can name, and with a place exactly when it is an issue."""
    from spellwarden_cli import analysis

    return (analysis._cached_category(entry) and isinstance(entry["id"], str) and entry["id"] in _CATEGORIES
            and entry["confidence"] == _CONFIDENCE and (entry["verdict"] == "issue") == bool(entry["spans"]))


def _lines_shown(review: ShortReview) -> dict[str, set[int]]:
    """The numbers of the lines that the requests show, by the real name of their file."""
    shown: dict[str, set[int]] = {}
    for request in review.requests:
        real = dict(request.paths)
        for name, rows in request.files:
            shown.setdefault(real.get(name, name), set()).update(number for number, _ in rows)
    return shown


__all__ = ["Prepared", "entry", "members", "places_of", "prepare", "run_parts"]
