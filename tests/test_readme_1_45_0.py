"""Engine 1.45.0: the README and the wrappers' note say what the release adds, with the names, file names and limits of the code:
the three formats for CI signers, signing on GitHub and GitLab and what it makes public for good, `--save-attestations`, the notice
`archive_not_read` and `verify` on a skill's own folder. Plain English (no em or en dash, no exclamation mark), and no sentence
says that a signature shows the content is safe."""
from __future__ import annotations

import re
from pathlib import Path

from attestation_support import SHA_A, TestKey, admission_facts, scan_facts, signed_bundle

from spellwarden_scan import attestation as att

from spellwarden_cli import api, attestation_files, attestations_live, ci, main, save_attestations
from spellwarden_cli.output import attestation

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8").replace("\r\n", "\n")
WRAPPERS = (ROOT / "wrappers" / "README.md").read_text(encoding="utf-8").replace("\r\n", "\n")
CI_FORMATS = tuple(name for name in attestation.STATEMENT_FORMATS if name != "attestation")
TAGS = "utm_source=github&utm_medium=readme&utm_campaign="

GITHUB_COMMANDS = r"""
spellwarden hash skills/deploy --write deploy.swpkg
gh attestation verify deploy.swpkg --repo acme/agents \
  --predicate-type https://spellwarden.ai/attestations/scan/v1 \
  --signer-workflow acme/agents/.github/workflows/spellwarden.yml \
  --source-ref refs/heads/main --format json > deploy.verified.json
spellwarden verify skills/deploy --trusted-statement deploy.verified.json
"""
GITLAB_COMMANDS = r"""
cosign verify-blob-attestation --bundle spellwarden-scan.sigstore.json \
  --certificate-identity "https://gitlab.com/acme/agents//.gitlab-ci.yml@refs/heads/main" \
  --certificate-oidc-issuer https://gitlab.com \
  --type https://spellwarden.ai/attestations/scan/v1 \
  --digest "$(spellwarden hash skills/deploy)" --digestAlg sha256
spellwarden verify skills/deploy --trusted-statement spellwarden-scan.sigstore.json
"""


def flat(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def section(heading: str, text: str = README) -> str:
    """The text from a heading to the next one of its level or above, outside code blocks."""
    level = len(heading) - len(heading.lstrip("#"))
    start = text.index(f"\n{heading}\n") + 1
    lines, inside_code = [], False
    for number, line in enumerate(text[start:].split("\n")):
        if line.startswith("```"):
            inside_code = not inside_code
        elif number and not inside_code and re.match(rf"#{{1,{level}}} ", line):
            break
        lines.append(line)
    return "\n".join(lines)


def paragraph(opening: str, text: str = README) -> str:
    """The one paragraph that starts with these words."""
    found = [part for part in text.split("\n\n") if part.lstrip("\n").startswith(opening)]
    assert len(found) == 1, (opening, len(found))
    return found[0]


def part(opening: str, until: str | None = None) -> str:
    """The paragraphs of "Signed attestations" from one bold opening to the next one named, or to the section's end."""
    text = section("### Signed attestations")
    start = text.index(f"\n**{opening}**")
    return text[start:text.index(f"\n**{until}**", start)] if until else text[start:]


SIGNED = section("### Signed attestations")
FORMATS = part("The formats for CI signers.", "Signing on GitHub.")
GITHUB = part("Signing on GitHub.", "What becomes public for good.")
PUBLIC = part("What becomes public for good.", "Signing on GitLab.")
GITLAB = part("Signing on GitLab.", "Keeping Spellwarden's own statements.")
SAVED = part("Keeping Spellwarden's own statements.")
READS = section("### What a scan reads")
LIMITS = section("### Limits")
SCHEMAS = section("### Schemas and compatibility")
CONNECTED = section("### Connected mode")


def has(text: str, *needles: str) -> None:
    text = flat(text)
    assert [needle for needle in needles if needle not in text] == []


def test_the_usage_line_and_the_table_name_the_new_option_and_formats():
    usage = README[README.index("spellwarden scan [PATH]"):README.index("spellwarden lock [PATH]")]
    assert "[--save-attestations DIR]" in usage
    assert main.build_parser().parse_args(["scan", "--save-attestations", "DIR"]).save_attestations == "DIR"
    rows = dict(re.findall(r"^\| `([a-z-]+)`(?: \(default\))? \| (.+) \|$", section("### Reports"), re.M))
    for name in attestation.STATEMENT_FORMATS:
        assert name in rows, name
        assert "`scan` only" in rows[name], name
    assert len(CI_FORMATS) == 3
    for name, given in zip(CI_FORMATS, ("predicate-path", "predicate-type", "subject-checksums"), strict=True):
        assert rows[name].startswith("since 1.45.0") and f"`{given}` of `actions/attest`" in rows[name], name
    assert "It is the one format that may write no file" not in README  # four may, since 1.45.0
    assert "the only formats that may write no file" in rows["attestation"]


def test_the_archive_notice_is_explained_where_the_reader_looks():
    has(READS, "an archive of another format (tar, gzip, bzip2, xz, zstd, 7z, rar) is not opened",
        "In a skill or an instruction file, an archive", "`kit.zip (2 archives in it)`", "only the names are read",
        "the notice `archive_not_read`", "is named `container (member path)`", "A plain tar whose bytes read as text is judged as that text",
        "is still the error `unreadable` (`archive_not_opened`)",
        "of them the Markdown report lists `archive_not_read` and no other",
        "the SARIF, GitLab Code Quality and CycloneDX reports show none")
    assert "the Markdown, SARIF, GitLab Code Quality and CycloneDX reports show none" not in README
    limit = flat(paragraph("Since 1.45.0 an archive in a skill or an instruction file, in a format the scanner does not open", LIMITS))
    has(limit, "`archive_not_read`", "the archive is shown and its members are never judged", "never passes by silence",
        "unpack the archive to have its content scanned")
    assert limit.count(". ") == 0 and limit.endswith(".")  # one sentence
    has(paragraph("Since 1.45.0", SCHEMAS), "`attestations_inside_content`", "refuses a report that holds it",
        "`archive_not_read`", "`attestation_not_available`", "`attestations_not_saved`", "is in the CHANGELOG, first a fix for scans of a folder below the top of a repository")


def test_the_section_says_how_the_ci_formats_are_written_and_when_not():
    has(FORMATS, *(f"`{name}`" for name in attestation.STATEMENT_FORMATS), "from one statement", "`--user` and `--staged`",
        f"more than {att.SUBJECTS_MAX:,} items", "`actions/attest` itself takes 1,024",
        "scan narrower paths, each with its own attestation", "never change the exit code",
        "The scanner signs nothing and holds no private key")


def test_the_two_ci_flows_are_the_specs_commands():
    assert f"```sh{GITHUB_COMMANDS}```" in GITHUB
    assert f"```sh{GITLAB_COMMANDS}```" in GITLAB
    has(GITHUB, "`attest: true`", "from its 1.45.0 release", "`id-token: write`", "`attestations: write`",
        "no changed, missing or untracked file below `path`", "only on `push`, `schedule` and `workflow_dispatch` of the default branch",
        "with a complete checkout at the commit of the event", "`scan-incomplete/v1`",
        "`--source-ref` with the default branch is what refuses a statement made over a pull request's content",
        "checks the signature and the type and nothing in the statement", "at most 30 attestations", "`--limit`")
    has(GITLAB, "`attest: true`", "from its 1.45.1 release", f"`{ci.GITLAB_ATTESTATION}`", "a second job", "`cosign`",
        "GitLab.com only", "`attest-public-log: true`", "`scan-incomplete/v1`",
        "cosign, like `gh`, checks the signature, the digest and the type; `spellwarden verify` judges what the statement says")


def test_what_becomes_public_is_said_for_both_forges():
    has(PUBLIC, "for good", "cannot be taken back", "the repository, the workflow file, the branch, the commit and the run",
        "the digest of every item", "GitHub serves the whole statement to anyone",
        "the paths of the skills", "the rule ids and counts of their findings", "accepted findings included",
        "the names of the servers", "A private repository")
    has(GITLAB, "public log that cannot be erased",
        "the project's path, its CI file, the branch, the commit and the pipeline, and the digest of every item",
        "The digest of a server that was not probed is the hash of its address",
        "which GitLab lets anyone download from a public project unless you restrict them")
    # the warning comes before the commands and before any reader has turned the input on elsewhere in the README
    assert "What becomes public for good" in GITHUB[:GITHUB.index("```")]
    assert "public" in flat(paragraph("**Signed attestations.**", section("## Use it in CI")))


def test_the_section_on_saved_statements_has_the_codes_limits_and_the_warning():
    has(SAVED, "`spellwarden scan --save-attestations DIR`", "connected mode only",
        "A run with no credential ends with the error `connected_config` and exit 2",
        "from a fork or by Dependabot", "fell back to free mode", "keep the result and the exit code they have without the option",
        "so the option can stay set for every event",
        "`spellwarden-admission-KIND-NAME-DIGEST-YYYYMMDD.sigstore.json`", "`spellwarden-scan-KIND-NAME-DIGEST-YYYYMMDD.sigstore.json`",
        "the day of the scan", "`attestation_not_available`", "`attestations_not_saved`",
        "Nothing checks the signatures while saving", "`spellwarden verify --attestations DIR`",
        "outside every skill and plugin folder", "`attestations_inside_content`", "a directory outside the checkout",
        "name the organisation, its registry's policy values and the counts of each admitted item",
        "a job of a public repository should not publish `DIR` unless that is meant",
        "a statement an earlier run saved stays in `DIR`", "until its `valid_until` or `--max-age` ends it",
        "starts from an empty directory",
        f"At most {save_attestations.NOT_AVAILABLE_MAX} items without a statement are named", "the count of the rest",
        "never written over each other", "names the file", "only adds files", "never replaces or deletes what it finds in `DIR`",
        "A file already there with the same content counts as saved",
        "When it is a symbolic link, or is reached through one in the checkout, nothing is asked for or saved",
        "A link above the checkout is followed")
    assert "adds and replaces" not in SAVED
    has(SAVED, "the first 12 characters of the digest", "The date of an admission is the day it was issued")


def test_the_file_names_are_the_ones_the_command_writes():
    """The two names of the README, with its words replaced by what they stand for, are the names of two real statements."""
    key = TestKey()
    asked = attestation_files.Wanted("skill", SHA_A, SHA_A, "skill", ("skills/deploy",))
    statement = att.admission_statement(admission_facts())
    file, _ = attestation_files.admission_file(signed_bundle(statement, key).decode(), asked,
                                               statement["predicate"]["registry"]["organisation"]["slug"])
    scan = att.scan_statement(scan_facts(signer="spellwarden", statement_id="att_" + "b" * 26))
    scan_file = attestation_files.scan_file(signed_bundle(scan, key).decode(), "att_" + "b" * 26)
    for what, name, made in (("admission", file.name, statement["predicate"]["issued_at"]),
                             ("scan", scan_file.name, scan["predicate"]["scanned_at"])):
        (shown,) = set(re.findall(rf"`(spellwarden-{what}-[A-Z-]+\.sigstore\.json)`", SAVED))
        shape = re.escape(shown).replace("KIND", "skill").replace("NAME", "(skills-)?deploy")
        assert re.fullmatch(shape.replace("DIGEST", SHA_A[:12]).replace("YYYYMMDD", made[:10].replace("-", "")), name), name


def test_the_connected_section_names_the_call_and_its_exception():
    sent = section("#### What is sent")
    leave = flat(sent[sent.index("Only these leave the runner"):]).split(". ")[0]
    assert "`--save-attestations`" in leave and "the registry check" in leave and "the upload" in leave
    has(sent, "the same kinds and identities the registry check sends for the whole repository",
        "`skill`", "`server`", "`command`", "`plugin`", "`marketplace`")
    calls = section("#### The calls")
    assert "At most six requests and their retries, all to" not in README
    has(paragraph("At most six requests and their retries", calls), "`--save-attestations`",
        f"at most {save_attestations.CALLS_MAX}")
    row = next(line for line in calls.split("\n") if line.startswith("| `POST /orgs/{slug}/ci/attestations` |"))
    has(row, "`--save-attestations`", f"one for every {save_attestations.BATCH} items",
        f"more when an answer is over {api.RESPONSE_MAX // 2**20} MiB", f"at most {save_attestations.CALLS_MAX} in a run")
    exits = flat(paragraph("After the first authenticated answer, every failure exits 2", calls))
    assert "`--save-attestations`" in exits and "`attestations_not_saved`" in exits
    config = next(line for line in section("#### Errors and their fixes").split("\n") if line.startswith("| `connected_config` |"))
    has(config, "`--save-attestations` was given to a run with no credential")
    assert not re.search("fork|Dependabot|free mode", config)


def test_the_limits_section_records_the_limits_of_saving():
    limit = paragraph("Since 1.45.0 saving Spellwarden's statements follows the same rule.", LIMITS)
    has(limit, f"{save_attestations.BATCH} items a request", f"passes {api.RESPONSE_MAX // 2**20} MiB is halved",
        f"at most {save_attestations.CALLS_MAX} requests a run", f"at most {save_attestations.NOT_AVAILABLE_MAX} items",
        "the count of the rest is shown", "1 MiB", "counted as not valid and not written",
        "never an exit code and never a changed result", "What Spellwarden's service sends", "What the scanner writes")


def test_new_links_carry_the_campaign_tags_and_identifiers_do_not():
    links = re.findall(r"\]\((https://(?:dash\.)?spellwarden\.ai/[^)]*)\)", SIGNED + section("## Use it in CI").split("### ")[0] + WRAPPERS)
    assert [link for link in links if TAGS not in link] == []
    assert f"https://spellwarden.ai/docs/signed-attestations?{TAGS}signed-attestations" in links
    for identifier in (att.SCAN_PREDICATE_TYPE, att.SCAN_INCOMPLETE_PREDICATE_TYPE, attestations_live.KEYS_URL):
        assert identifier in SIGNED, identifier
        assert f"{identifier}?" not in README and f"]({identifier}" not in README, identifier


def test_the_own_folder_rule_is_said():
    own = paragraph("Since 1.45.0 a skill's own folder", SIGNED)
    has(own, "the name in its front matter", "its folder's name when it has none", "`changed`",
        "Only the digest makes a skill `verified`", "`missing`",
        "This is for skills only.",
        "A local plugin given as `PATH` itself is `verified` when nothing changed",
        "it is `changed` if its own folder was scanned too, and `missing` if the folder above was",
        "Up to 1.44.0", "scan and sign that folder again")
    assert "covers none of its files" not in README
    (row,) = [line for line in SIGNED.splitlines() if line.startswith("| a local plugin folder |")]
    has(row, "`plugin-dir:PATH`", "the package hash of the folder")


def test_the_ci_section_and_the_wrappers_note_have_the_two_inputs():
    use = paragraph("**Signed attestations.**", section("## Use it in CI"))
    has(use, "`attest`", "`save-attestations`", "from their 1.45.0 release", "[Signed attestations](#signed-attestations)")
    attest = section("## The `attest` input (1.45.0)", WRAPPERS)
    has(attest, "from their 1.45.0 release", "| Wrapper | Input | Values | How the scanner receives it |", "`SW_ATTEST`",
        f"`{ci.GITLAB_ATTESTATION}`", "`false` (the default), `true`", "`CI_COMMIT_BRANCH`", "`CI_DEFAULT_BRANCH`",
        *(f"`{source}`" for source in ci.GITLAB_TRUSTED_SOURCES), "an empty or unset `SW_ATTEST`", "as a usage problem")
    for name, file in zip(CI_FORMATS, ("predicate.json", "type.txt", "subjects.txt"), strict=True):
        has(attest, f"`--format {name} --output spellwarden-scan.{file}`")
    save = section("## The `save-attestations` input (1.45.0)", WRAPPERS)
    has(save, "from their 1.45.0 release", "| Wrapper | Input | Values | How the scanner receives it |", "`SW_SAVE_ATTESTATIONS`",
        "`--save-attestations VALUE` when not empty", "the one argument `--save-attestations=VALUE`", "in every event", "from a fork or by Dependabot", "fell back to free mode",
        "`attestations_not_saved`, not an error", "`connected_config`")


def test_no_sentence_claims_more_than_the_signature_proves():
    has(SIGNED, "It does not say that the content is safe")
    for text in (SIGNED, WRAPPERS, section("## Use it in CI")):
        assert not re.search(r"(proves?|guarantees?|certif(y|ies)|ensures?)[^.]{0,80}\b(safe|harmless|secure)\b", flat(text))


def test_no_dash_character_and_no_exclamation_mark_in_the_new_text():
    texts = {"signed": SIGNED, "wrappers": WRAPPERS, "schemas": paragraph("Since 1.45.0", SCHEMAS),
             "archive": paragraph("Since 1.45.0 an archive in a skill", LIMITS),
             "saving": paragraph("Since 1.45.0 saving", LIMITS),
             "reads": paragraph("Since 1.33.0 every listing also reads", READS),
             "ci": paragraph("**Signed attestations.**", section("## Use it in CI")),
             "connected": re.sub(r"```.*?```", "", CONNECTED, flags=re.S)}
    assert [name for name, text in texts.items() if re.search("[\u2013\u2014!]", text)] == []
