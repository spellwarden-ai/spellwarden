"""`spellwarden scan --opinions` (2.0.0): a second opinion on each finding from the model endpoint the user names, beside the
finding: likely real, likely harmless or cannot tell, with a sentence and a quoted line that was found in the file
(`spellwarden_scan.opinion`, which holds the request and the checks of the answer).

An opinion changes no severity, no exit code, no `--fail-on` outcome and no baseline; the reports only list the findings of one
severity by it. `spellwarden baseline review` offers the findings called likely harmless to a person, one by one. Nothing here is
uploaded. A finding without an opinion is said, never shown as harmless. Imported only under `--opinions`."""
from __future__ import annotations

import json
import os
import tempfile
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from typing import TYPE_CHECKING

from spellwarden_scan import analyzer, opinion

from spellwarden_cli.discover import Discovery
from spellwarden_cli.report import Notice, ReportFinding

if TYPE_CHECKING:  # the modules of the model client are imported only where a request is made
    from spellwarden_cli.analysis import AnalyzeOptions

FAILURES = 3  # endpoint errors in a row after which no more is asked


def _texts(found: Discovery) -> dict[str, tuple[str, dict[str, bytes]]]:
    """Per item the path of its main text and its files, by the paths the findings name."""
    texts = {skill.path: (skill.as_written(skill.engine_key()), {skill.as_written(path): data
                                                                 for path, data in skill.engine_files().items()})
             for skill in found.skills}
    return {**{one.path: (one.path, {one.path: one.content}) for one in found.instruction_files}, **texts}


def _cached(path: str | None, request: opinion.OpinionRequest) -> dict[str, opinion.Opinion] | None:
    """The kept answer to the same question, read as strictly as a new one, or None."""
    if path is None:
        return None
    try:
        with open(path, encoding="utf-8") as handle:
            rows = json.load(handle)
        found, reason = opinion.parse_opinions(json.dumps({"nonce": request.nonce, "opinions": rows}), request)
    except (OSError, ValueError, RecursionError):
        return None
    return found if reason is None and len(found) == len(request.asked) else None


def _keep(path: str, request: opinion.OpinionRequest, found: Mapping[str, opinion.Opinion]) -> None:
    """A cache that cannot be written never ends the scan."""
    sent = {real: name for name, real in request.named.items()}
    rows = []
    for number, mark in enumerate(request.asked, start=1):
        row = found[mark].to_dict()
        rows.append({"finding": number, **row, "quote": {**row["quote"], "path": sent[row["quote"]["path"]]}})
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=os.path.dirname(path), prefix=".spellwarden-",
                                         delete=False) as handle:
            json.dump(rows, handle)
        os.replace(handle.name, path)
    except OSError:
        return


def _ask(client, request: opinion.OpinionRequest, options: AnalyzeOptions) -> dict[str, opinion.Opinion]:
    """The opinions of one request; a reply that breaks the format is asked for once more. Raises `ModelError`."""
    from spellwarden_cli.analysis import prompt_was_cut

    for attempt in range(1 + analyzer.MAX_RETRIES):
        sampling = {"temperature": analyzer.RETRY_TEMPERATURE, "schema": opinion.SCHEMA} if attempt else {}
        reply = client.complete(request.system, request.user, max_tokens=opinion.MAX_TOKENS, **sampling)
        if prompt_was_cut(request, getattr(reply, "prompt_tokens", None)):
            return {}
        if options.key is not None and options.key.value:  # a model that repeats the key
            reply = reply.replace(options.key.value, "***")
        found, reason = opinion.parse_opinions(reply, request)
        if reason is None:
            return found
    return {}


def give(found: Discovery, findings: Sequence[ReportFinding], options: AnalyzeOptions, titles: Mapping[str, str],
         notices: list[Notice], *, client_factory: Callable[[AnalyzeOptions], object] | None = None
         ) -> tuple[list[ReportFinding], dict]:
    """`findings` with an `opinion` on each one the model gave one about, the report's block `opinions`, and the notice
    `second_opinion`. An accepted finding is not asked about."""
    from spellwarden_cli.model_client import ModelClient, ModelError

    client = client_factory(options) if client_factory is not None else ModelClient(options.endpoint, options.model, options.key)
    by_item: dict[str, list[ReportFinding]] = {}
    for row in findings:
        if not row.suppressed and opinion.asked_about(row.finding):
            by_item.setdefault(row.item, []).append(row)
    texts, given, failed, error = _texts(found), {}, 0, None
    for item in sorted(by_item):
        if item not in texts or failed >= FAILURES:
            continue
        main, files = texts[item]
        for request in opinion.build_requests(files, [row.finding for row in by_item[item]], titles, main=main):
            path = os.path.join(options.cache_dir, f"{_key(request, options.model)}.json") if options.cache_dir else None
            answers = _cached(path, request)
            if answers is None:
                try:
                    answers = _ask(client, request, options)
                    failed = 0
                except ModelError as problem:
                    failed, error = failed + 1, problem
                    if failed >= FAILURES:
                        break
                    continue
                if path is not None and len(answers) == len(request.asked):
                    _keep(path, request, answers)
            given.update({(item, mark): answer for mark, answer in answers.items()})
    marked = [replace(row, opinion=answer.to_dict())
              if not row.suppressed and (answer := given.get((row.item, row.finding.fingerprint))) is not None else row
              for row in findings]
    asked = sum(len(rows) for rows in by_item.values())
    counts = Counter(row.opinion["opinion"] for row in marked if row.opinion is not None)
    model = analyzer.canonical_model(options.model)
    block = {"model": options.model, "version": opinion.OPINION_VERSION, "measured": model in opinion.MEASURED,
             "findings": asked, **{name: counts[name] for name in opinion.OPINIONS}, "without": asked - counts.total()}
    notices.append(Notice("second_opinion", "", _said(block, error)))
    return marked, block


def _key(request: opinion.OpinionRequest, model: str) -> str:
    import hashlib

    return hashlib.sha256(f"opinion\n{request.digest}\n{model}".encode()).hexdigest()


def _said(block: Mapping, error: object) -> str:
    message = (f"Second opinion ({block['model']}) on {block['findings']} findings: "
               + ", ".join(f"{block[name]} {opinion.WORDS[name]}" for name in opinion.OPINIONS)
               + f", {block['without']} without one. Advisory: it changes no severity and no exit code.")
    if error is not None:
        message += f" The endpoint failed: {error.code}{f' ({error.status})' if error.status else ''}."
    if not block["measured"]:
        names = " and ".join(one["name"] for one in opinion.MEASURED.values())
        message += f" Unmeasured model: the published rates are those of {names}."
    return message


__all__ = ["give"]
