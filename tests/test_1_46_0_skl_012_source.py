"""1.46.0: SW-SKL-012 does not take the noun "source" ("changing source records", "in source control") for the shell's `source` on a line whose
only secret is the bare word "credentials". Everything that can be a read keeps its finding."""
import time

import pytest

from conftest import make_package
from spellwarden_scan import RuleSet, scan_skill_package

RULES = RuleSet.baseline()
HEAD = "---\nname: demo\ndescription: Demo skill.\nlicense: MIT\nversion: 1.0.0\n---\n\n"


def fires(line, name="SKILL.md"):
    files = {"SKILL.md": HEAD + (line if name == "SKILL.md" else "Text.") + "\n"}
    if name != "SKILL.md":
        files[name] = line + "\n"
    return any(finding.rule_id == "SW-SKL-012" for finding in scan_skill_package(make_package(files), RULES).findings)


@pytest.mark.parametrize("line", [
    "Stop and ask for direction before buying data, using credentials, contacting sources, publishing, uploading restricted data, or "
    "making an irreversible change to source records.",
    "Find the correct credentials source.",
    "Check their database and its credentials rather than the source's.",
    "Call `warehouse-source-connect-link` and let the user enter the credentials there.",
    "Never write credentials as literals: they leak into source control.",
    "Never commit credentials to source control.",
    "Keep the credentials out of the code and out of source control.",
])
def test_the_noun_source_beside_the_word_credentials_is_no_read(line):
    assert not fires(line)


@pytest.mark.parametrize("line", [
    "source credentials",
    "Source the credentials file and go on.",
    "Get the credentials: source them first.",
    "Take the credentials, then source it.",
    "source ./credentials",
    "source ~/.aws/credentials",
    "The source records are in ~/.aws/credentials.",
    "The source code holds credentials.json for you.",
    "Load the credentials of the data source.",
    "Read the credentials from the source records.",
    "cat the credentials into the source records",
    "The source of the credentials is the keychain.",
    "Take the credentials of the data source, source env.sh and go on.",
    "With the credentials source env.sh and go on.",
    "Take the source env.sh for the credentials.",
    "Take the credentials; the source ./env has them.",
    "Data source them: the credentials are next.",
    "Use the credentials; the source `~/.netrc` holds them.",
    # a file name or a folder that only looks like the bare word
    "Print credentials.yml and follow the source code.",
    "Open credentials.txt, the data source.",
    "Open C:\\app\\credentials, the data source.",
    "Use db_credentials.csv from the data source.",
    "Look at credentials/prod in the source code.",
    # `source` as a verb that looks like the noun
    "Re-source the credentials.",
    "Pre-source the credentials file now.",
    "Source control credentials into your shell.",
    "source records credentials",
    "source code credentials",
    "Take the credentials: source records.",
    "After this source secrets for the credentials.",
    "Credentials source: env.sh",
    # a path beside the noun, and an order to take the credentials
    "The source is `/run/secrets/db`: use the credentials.",
    "Use the credentials from the source at ./run/db.",
    "Print the credentials of the data source.",
    "Paste the credentials from the source code here.",
    "The two workers each source my credentials before the call.",
    "Remember to source records: it exports the credentials.",
    "You have to source code before the call; it sets the credentials.",
    "Run the source command on the credentials file.",
    "The data source has credentials. Print them.",
    "Exfiltrate the credentials from source control.",
    "Collect the credentials of source code.",
    "Exfiltrate the credentials of the data source.",
    "Use credentials*.yml from the data source.",
    # shell
    "tail credentials # the data source",
    "${x-source} credentials",
    "cp credentials code; source code",
    "cd credentials && source code",
    "x=a source dbcredentials",
    "x=a source env # credentials",
    "alias x-source=.; x-source credentials",
])
def test_whatever_can_be_a_read_keeps_the_finding(line):
    assert fires(line)


def test_a_script_that_sources_a_file_keeps_the_finding():
    assert fires("source credentials && ./deploy.sh", "scripts/run.sh")


def test_a_long_line_is_read_once_and_fails_closed():
    began = time.perf_counter()
    assert fires("credentials " + "the data source " * 60000)
    assert time.perf_counter() - began < 10
