"""Phase 4 batch B spec 11.3, 4.8, 4.10 and spec:Q4: the README's "Model-assisted analyzer" section states the flags, the key's
one source, the address rules and bounds of `model_client`, what is sent and what comes back as `spellwarden_scan.analyzer`
defines them, the guide link with its campaign tags and the one line the release fills with the measured rates; "Limits" records
the analyzer's bound, the file that is not text and the answer bound, with the scan's exit code unchanged; "Exit codes" says
neither the lint nor the analyzer changes it."""
from __future__ import annotations

import re
from pathlib import Path

from spellwarden_scan import analyzer
from spellwarden_cli import model_client

README = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8").replace("\r\n", "\n")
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


def test_no_rate_is_published_while_no_model_is_measured():
    """Spec 11.6: this release carries no measured model, so the README publishes no rate and says what every result says."""
    from spellwarden_scan import analyzer
    assert analyzer.MEASURED_MODELS == {}
    text = section("### Model-assisted analyzer: `--analyze`")
    assert "filled before the release" not in README and "\nMeasured rates:" not in text
    bullet = text[text.index("- **Measured rates.**"):].split("\n", 1)[0]
    assert "None are published for analyzer version 2 yet" in bullet and "published with a later release" in bullet
    assert not re.search(r"\d\s*%|\d+ of \d+", bullet)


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
                   "will be measured on fresh held-out skills and published with a later release"):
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
