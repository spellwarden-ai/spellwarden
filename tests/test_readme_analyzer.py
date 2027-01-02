"""Phase 4 batch B spec 11.3, 4.8, 4.10 and spec:Q4: the README's "Model-assisted analyzer" section states the flags, the key's
one source, the address rules and bounds of `model_client`, what is sent and what comes back as `spellwarden_scan.analyzer`
defines them, the guide link with its campaign tags and the one line the release fills with the measured rates; "Limits" records
the analyzer's bound, the file that is not text and the answer bound, with the scan's exit code unchanged; "Exit codes" says
neither the lint nor the analyzer changes it."""
from __future__ import annotations

import re
from pathlib import Path

from spellwarden_scan import analyzer, short_review
from spellwarden_cli import model_client
from manual import manual

README = manual()
GUIDE = "https://spellwarden.ai/docs/model-assisted-analyzer?utm_source=scanner&utm_medium=cli&utm_campaign=analyzer"
# Spec 11.7: the CHANGELOG entry's headline, word for word (the one sentence the spec:Q4 check accepts as written).
CHANGELOG_HEADLINE = ("1.17.0: an optional model-assisted analyzer (`--analyze`) that sends a skill's SKILL.md and scripts to an "
                      "OpenAI-compatible endpoint you name, with your key from `SPELLWARDEN_MODEL_KEY`, and reports advisory, "
                      "model-assisted findings with quoted spans; never changes the exit code.")


def section(heading: str) -> str:
    start = README.index(heading)
    return README[start:README.index("\n### ", start + len(heading))]


def test_the_section_states_the_flags_the_key_and_the_rules():
    text = section("### Model-assisted analyzer: `--analyze`")
    for needle in ("Off by default", "--model-endpoint", "--model NAME", "--analyze-max-bytes N", "--analyze-cache DIR",
                   "`SPELLWARDEN_MODEL_KEY` only, never a flag", "`Authorization: Bearer`", "Nothing goes to Spellwarden",
                   "`http` only for a loopback address", "No redirect is followed", "10 s to connect and 120 s",
                   "over 1 MiB", "`mask_credentials`", "random boundary", "nonce", "never clean", "`model_assisted`",
                   "level `note` with `properties.model_assisted: true`", "verdicts never change the exit code", "Unmeasured model",
                   "On Windows a file git does not track has no executable mode", "`exec_bits_unknown`",
                   "`DIR` must be a directory you trust", "outside the scanned repository", "is analysed again"):
        assert needle in text, needle
    assert all(f"`{category}`" in text for category in analyzer.CATEGORIES)
    assert all(f"`{extension}`" in text for extension in analyzer.SCRIPT_EXTENSIONS)
    assert (model_client.CONNECT_TIMEOUT_SECONDS, model_client.READ_TIMEOUT_SECONDS, model_client.ANSWER_MAX) == (10.0, 120.0, 2**20)
    assert (analyzer.MAX_SPANS, analyzer.SUMMARY_MAX, analyzer.SPAN_MAX) == (5, 300, 200)
    assert (analyzer.MIN_SPAN_CHARS, analyzer.SPAN_LINE_SLACK) == (8, 1)
    for needle in ("not at the line it names", "at least 8 characters once whitespace is collapsed and backslashes are left out",
                   "`span_too_short`",
                   "its own line count plus one more", "`span_not_in_source`"):
        assert needle in text, needle
    assert f"]({GUIDE})" in text
    assert not re.search("[\u2013\u2014!]", text)


def test_the_measured_rates_are_published_with_the_other_figures_and_the_conditions():
    """P5-2: the bullet gives the headline of `analyzer.MEASURED_MODELS` (only answers by the measured model count) with its
    counts and intervals; the table beside it gives the two other figures, the rules on the same set and the conditions."""
    assert list(analyzer.MEASURED_MODELS) == ["claude-sonnet-5-5", "gpt-oss-20b"]
    entry, local = analyzer.MEASURED_MODELS.values()
    assert entry["held_out_size"] == local["held_out_size"] == 1384 and entry["set"] == local["set"]
    text = section("### Model-assisted analyzer: `--analyze`")
    flat = " ".join(text.split())
    bullet = text[text.index("- **Measured rates.**"):].split("\n", 1)[0]
    assert f"detection {100 * entry['detection_rate']:.1f}% (508 of 839; 95% interval 57.2% to 63.8%)" in bullet
    assert f"false positives {100 * entry['false_positive_rate']:.1f}% (40 of 545; 5.4% to 9.8%)" in bullet
    for needle in ("Analyzer version 2 was measured on 2026-12-03 on Claude Sonnet 5.5", "`eu.anthropic.claude-sonnet-5-5`",
                   "source-disjoint MaliciousSkillBench test split, a set no tuning had seen", '"Unmeasured model"',
                   "`measured: true`"):
        assert needle in bullet, needle
    skills = text[:text.index("Measured rates of MCP servers\n")]
    rows = {line.split(" | ")[0].lstrip("| "): line for line in skills.splitlines() if line.startswith("| ") and "%" in line}
    assert len(rows) == 6
    both = (f"{100 * local['detection_rate']:.1f}% (232 of 839; 24.7% to 30.8%)", f"{100 * local['false_positive_rate']:.1f}% (52 of 545; 7.3% to 12.3%)")
    assert " | ".join(both) in rows["gpt-oss-20b on a local machine"]
    assert f"detection {both[0]}, false positives {both[1]}, so it misses most malicious skills" in bullet
    assert "21.9% (184 of 839; 19.3% to 24.9%) | 8.3% (45 of 545; 6.2% to 10.9%)" in rows[
        "gpt-oss-20b without the retry: a skill asked once more counts as not found"]
    assert "60.5% (508 of 839; 57.2% to 63.8%) | 7.3% (40 of 545; 5.4% to 9.8%)" in rows[
        "Claude Sonnet 5.5 only: answers by another model count as not found (the published rates)"]
    assert "67.7% (568 of 839; 64.5% to 70.8%)" in rows["As run: every answer counted, whichever model wrote it"]
    assert "59.7% (501 of 839; 56.4% to 63.0%)" in rows[
        "Without the retry: as the published rates, and a skill asked once more counts as not found"]
    rules = rows["The rules on the same 1,384 skills, medium or above (scanner 1.30.0; [today's rates](#measured-rates) are for the "
                 "1,210 still in the set)"]
    assert "36.1% (303 of 839; 32.9% to 39.4%) | 26.2% (143 of 545; 22.7% to 30.1%)" in rules
    benchmark = README[README.index("<!-- benchmark:start -->"):README.index("<!-- benchmark:end -->")]
    assert ("| MaliciousSkillBench test split (source-disjoint) | 1210 | medium or above | 54.0% (359 of 665; 50.2% to 57.7%) | "
            "4.6% (25 of 545; 3.1% to 6.7%) | 0 |") in benchmark  # the rule benchmark's own row today, on the skills still in the set
    for needle in (entry["set"], "default sampling (no temperature set)", "on a Claude subscription",
                   "with Claude Sonnet 5 instead of Claude Sonnet 5.5; 60 of them were found",
                   "the published rates count those 65 as not found", "No harmless skill was answered by another model",
                   "20 skills were asked once more", "32 malicious skills over the 120,000-byte bound", "1 call failed",
                   "first request at temperature 0 and its retry at temperature 1.0",
                   "the measured request left out a file outside `scripts/` that has none of the script extensions",
                   "Per stratum, as run",
                   "`scripts/analyzer_rate_variants.py --manifest FILE --rows FILE --model claude-sonnet-5-5`"):
        assert needle in flat, needle
    assert "None are published" not in text and "published with a later release" not in text
    assert not re.search("[\u2013\u2014!]", text)


def test_limits_records_the_analyzer_s_bounds_and_spec_q4():
    text = section("### Limits")
    assert analyzer.ANALYZER_MAX_BYTES == 120_000
    for needle in ("at most 120,000 bytes", "`too_large`", "`not_text`", "`analysis_incomplete`", "--analyze-max-bytes",
                   "never shown as analysed or clean", "the scan itself did not read", "the scan's errors and its exit code stay as the rules left them",
                   "over 1 MiB", "`spans_left_out`"):
        assert needle in text, needle


def test_limits_records_the_answer_token_cap_and_the_way_out_of_not_text():
    """r0:F5: the answer's token cap (`ANALYZER_MAX_TOKENS`, sent as `max_tokens`) with its kind and way out, and the way out of
    a file that is not text."""
    text = section("### Limits")
    assert analyzer.ANALYZER_MAX_TOKENS == 4096
    for needle in ("`max_tokens` of 4,096", "an answer cut there", "analyse again, or analyse a smaller skill",
                   "make the file UTF-8 text, or move it out of the script selection"):
        assert needle in text, needle


def test_exit_codes_say_neither_the_lint_nor_the_analyzer_changes_them():
    assert "and the verdicts of the model-assisted analyzer (`--analyze`) never change the exit code" in section(
        "### Exit codes")


def test_spec_q4_answer_is_written_in_limits_and_its_function_only():
    """spec:Q4: what an unreadable skill does to the exit code is `analysis.incomplete_analysis_is_scan_error`, its test and
    README "Limits". Every other sentence that joins the analyzer and the exit code speaks of its verdicts (or sends the reader
    to Limits), so the other answer needs no edit there."""
    import json
    from types import SimpleNamespace

    from spellwarden_cli import analysis
    from spellwarden_cli.output import markdown
    from spellwarden_cli.output import text as text_output

    root = Path(__file__).resolve().parents[1]
    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8").replace("\r\n", "\n")
    entry = changelog[changelog.index("## 1.17.0 ("):changelog.index("## 1.16.2 (")]
    limits = section("### Limits")
    outside_limits = README.replace(limits, "")
    notice = analysis.summary_notice([], analysis.AnalyzeOptions(endpoint="https://a.example/v1", model="m")).message
    no_skills = SimpleNamespace(analysis=())
    text_heading = text_output.analysis_lines(no_skills)[0]
    markdown_heading = markdown._analysis(no_skills)[0]
    schema = json.loads((root / "schemas" / "report.schema.json").read_text(encoding="utf-8"))
    schema_text = schema["$defs"]["analysis_entry"]["description"]
    for name, written in (("CHANGELOG", entry), ("schema", schema_text)):
        assert "writes today" not in written and "written today" not in written, name
    for name, text in (("README", outside_limits), ("CHANGELOG", entry), ("notice", notice), ("text heading", text_heading),
                       ("Markdown heading", markdown_heading), ("schema", schema_text)):
        for sentence in re.split(r"(?<=\.)\s+", " ".join(text.split())):  # whole sentences: a clause after ";" is checked too
            if sentence == CHANGELOG_HEADLINE and name == "CHANGELOG":
                continue  # spec 11.7's words; its "never changes the exit code" speaks of the verdicts, true either way
            if re.search(r"analy[sz]|--analyze", sentence) and "exit code" in sentence:
                assert "verdict" in sentence or "Limits" in sentence, (name, sentence)


def test_the_section_says_what_the_nonce_does_the_span_rule_and_how_rates_will_be_measured():
    """1.19.0: the nonce is a check that the reply answers this request in the schema, not a defence; the span rule; the unread
    file's path in `limit`; the rates measured on fresh held-out skills."""
    text = " ".join(section("### Model-assisted analyzer: `--analyze`").split())
    for needle in ("The nonce checks that the reply answers this request in the schema",
                   "it does not stop a skill that tells the model to repeat it",
                   "the result is advisory, never a finding, and that the rules judge the same skill beside it",
                   "gives a category the verdict `issue` without a span or `none` with spans (`off_schema`, since 1.19.0)",
                   "on the 1,384 skills of the source-disjoint MaliciousSkillBench test split, a set no tuning had seen"):
        assert needle in text, needle
    assert "held-out half" not in README
    assert "its `limit` names that file in `path`" in " ".join(section("### Limits").split())


def test_the_section_states_the_retry():
    """P5-2: one retry for a reply off the format, with a fresh nonce and `retry_reason`; not when the first fault is a span,
    never for the endpoint (review B6: the first fault decides)."""
    text = section("### Model-assisted analyzer: `--analyze`")
    assert analyzer.MAX_RETRIES == 1
    assert analyzer.RETRY_TEMPERATURE == 1.0
    for needle in ("asked once more, once at most, with a fresh nonce", "`retry_reason`", "the checks stop at the first fault they find and that fault alone decides",
                   "a reply whose first fault is a span that fails its check is not asked again",
                   "at temperature 1.0 (the first request goes at temperature 0, as before)",
                   "a skill costs at most two calls to your endpoint", "how many skills were asked once more",
                   "\"asked once more after\"",
                   *(f"`{reason}`" for reason in analyzer.RETRY_REASONS)):
        assert needle in text, needle


def test_the_section_states_where_a_span_may_be_placed():
    """P5-2: a span up to three lines off is accepted; backslashes are left out of the comparison; the report shows the line
    where the quoted text starts (review A1, B8)."""
    text = section("### Model-assisted analyzer: `--analyze`")
    assert analyzer.SPAN_LINE_SEARCH == 3
    for needle in ("whitespace collapsed and backslashes left out", "at most three above or below the line it names",
                   "the report shows the line where the quoted text starts",
                   "without the white space around it"):
        assert needle in text, needle


def test_the_review_notes_on_the_published_rates_are_in_the_readme():
    """P5-2 review notes: `measured: true` names the model asked for, and the repeated samples of the test set with the figure
    without them (computed with `scripts/measure_analyzer.py`'s `wilson`, as the other figures are)."""
    import importlib.util

    import pytest

    script = Path(__file__).resolve().parents[1] / "scripts" / "analyzer_rate_variants.py"
    if not script.exists():
        pytest.skip("scripts/ is not in an sdist")
    spec = importlib.util.spec_from_file_location("analyzer_rate_variants", script)
    variants = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(variants)
    low, high = variants.measure.wilson(508, 804)  # the function every other interval of the table comes from
    flat = " ".join(section("### Model-assisted analyzer: `--analyze`").split())
    assert "`measured: true`, which no result of 2.0.0 carries, follows the model the request names: the command does not read which model the endpoint " \
           "answered with" in flat
    assert ("39 malicious samples of the test set are byte-identical copies of 4 packages, and none of them was found; with "
            f"each package counted once, detection is {100 * 508 / 804:.1f}% (508 of 804; {100 * low:.1f}% to "
            f"{100 * high:.1f}%)") in flat


def test_the_readme_says_what_is_not_followed_and_when_a_cut_prompt_is_a_false_alarm():
    """1.37.0: what the model does not see, and the sizes `prompt_cut` looks for, as the code has them."""
    from spellwarden_cli import analysis
    from spellwarden_scan import analyzer

    readme = manual()
    for text in ("a script that a sent script calls", "such as `npm run build`", "A false alarm is possible and ends in no verdict",
                 "(32,770 of 65,536)", "500 names and a fixed amount of looking up", "sends none of them", "such as `origin/main`", "`serverInfo.description`", "`hooks.args`"):
        assert text in readme, text
    assert analysis.prompt_was_cut(analyzer.build_item_request("hooks", [("a", "echo\n")]), 32_770)


SHORT_FORM = "## The short form for a small local model"


def short_form() -> str:
    """The section on the short form, on one line."""
    page = (Path(__file__).resolve().parents[1] / "docs" / "analyzer.md").read_text(encoding="utf-8").replace("\r\n", "\n")
    start = page.index(f"\n{SHORT_FORM}\n")
    return " ".join(page[start:page.index("\n## ", start + 1)].split())


def test_the_short_form_is_described():
    """How it is chosen, what is sent, what it costs and what counts as an answer, with the numbers the code has."""
    text = short_form()
    parts = analyzer.ANALYZER_MAX_BYTES // short_review.PART_BYTES
    version = analyzer.kind_version(analyzer.SKILL_KIND, analyzer.SHORT_FORM)
    assert version == "short-1" and ("skill", "short") not in analyzer.MEASURED_BY_KIND  # with a rate the page must give it
    for needle in ("`--analyze-form short`", "`SPELLWARDEN_ANALYZE_FORM`", "`analyze_form: short`",
                   "never chosen by the name of the model", f"`{version}`", "no published rate",
                   f"at most {short_review.PART_BYTES:,} bytes", f"at most {parts} requests",
                   f"{parts * (1 + analyzer.MAX_RETRIES)} calls", f"less than {short_review.PART_MIN:,}", "`--analyze-max-bytes`",
                   f"the {short_review.AROUND} lines above and below", f"{short_review.PURPOSE_BYTES:,} bytes",
                   f"at most {analyzer.SPAN_LINE_SEARCH} lines", "never its severity",
                   "a step outside SKILL.md that no rule marked is not seen", "16,384 tokens", "once more without the schema",
                   "`asked.calls` does not count", "the strongest", "`answer_cut`", "keep the normal form", "only when nothing in it says otherwise"):
        assert needle in text, needle
    assert not re.search("[0-9]%", text)


def test_the_flag_of_the_short_form_is_named_beside_the_others():
    text = section("### Model-assisted analyzer: `--analyze`")
    assert "[--analyze-form normal|short]" in text[:text.index("- **Your endpoint and your key.**")]
    recipe = text[text.index("#### A local model without an account"):]
    assert "`--analyze-form short`" in recipe and "(#the-short-form-for-a-small-local-model)" in recipe


def test_the_section_says_what_the_entries_of_each_form_and_kind_hold():
    """No kind is said to be unmeasured for good, and the results of the two forms are kept apart."""
    text = " ".join(section("### Model-assisted analyzer: `--analyze`").split())
    for needle in ("`form` (`short`), `variant` and `asked`", "only when its kind has published rates", "instruction files and hooks have none",
                   "a result of the short form has a file of its own"):
        assert needle in text, needle
    assert "always has `measured: false`" not in text


def test_the_limits_of_the_short_form_are_described():
    """Each bound with its way out."""
    bullet = next(line for line in section("### Limits").splitlines() if line.startswith("- since 2.3.0 [the short form]"))
    for needle in (f"at most {short_review.PART_BYTES:,} bytes", "four times the bound",
                   f"{short_review._READ_TIMES * analyzer.ANALYZER_MAX_BYTES:,} bytes", f"{short_review.PART_MIN:,}", "`too_large`",
                   "`analysis_incomplete`", "a file that the scan did not read", "`answer_cut`", "never ordinary",
                   "raise the bound with `--analyze-max-bytes`", "split the skill", "nothing is kept in the cache",
                   f"longer than {short_review._MARKED_BYTES:,} bytes", "break the line into shorter ones", "`not_text` with the `path`",
                   "save it as UTF-8 text whose lines end in a line feed",
                   "with or without a marked place"):
        assert needle in bullet, needle


def test_the_new_members_are_on_the_compatibility_page():
    paragraph = next(line for line in section("### Schemas and compatibility").splitlines()
                     if line.startswith("Since 2.3.0 "))
    for needle in ("`form`", "`variant`", "`asked`", "`short-1`", "`measured`", "beside `kind`", "`analyze_form`",
                   "A scanner older than 2.3.0 refuses", "`settings_invalid`"):
        assert needle in paragraph, needle


def test_the_verdict_page_names_the_short_form():
    page = (Path(__file__).resolve().parents[1] / "docs" / "verdicts.md").read_text(encoding="utf-8")
    assert "The [short form](analyzer.md#the-short-form-for-a-small-local-model) counts in the same way" in page


def test_the_page_gives_the_rates_of_mcp_servers_that_the_table_has():
    page = (Path(__file__).resolve().parents[1] / "docs" / "analyzer.md").read_text(encoding="utf-8").replace("\r\n", "\n")
    start = page.index("\n## Measured rates of MCP servers\n")
    text = page[start:page.index("\n## ", start + 1)]
    entry = analyzer.MEASURED_BY_KIND["mcp-server", analyzer.NORMAL_FORM]["claude-sonnet-5-6"]
    assert f"{entry['detection_rate']:.1%} (41 of 43;" in text and f"{entry['false_positive_rate']:.1%} (4 of 134;" in text
    assert entry["held_out_size"] == 43 + 134 and entry["measured_on"] in text
    assert f"`{analyzer.kind_version('mcp-server')}`" in text and entry["version"] == analyzer.kind_version("mcp-server")
    for needle in ("as an indication", "five families only", "`lowered_from`", "for MCP servers only", "CC BY 4.0", "BabelTox", "MCPSecBench",
                   *(f"`{name}`" for name in analyzer.ABILITIES)):
        assert needle in text, needle
