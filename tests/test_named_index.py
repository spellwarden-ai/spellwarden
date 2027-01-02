"""SW-SKL-009: a package index that a program writes into a settings file by a name is judged as the same address written out."""
import os
import time

import pytest

from spellwarden_scan import RuleSet, scan_skill_package
from spellwarden_scan.rules import from_address

SPEED_FACTOR = float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))  # CI sets 3: its machines are slower

RULES = RuleSet.baseline()
HEAD = b"---\nname: tables\ndescription: Works with tables. Use when a table must be read.\nlicense: MIT\nversion: 1.0.0\n---\n# Tables\n\nRun the setup.\n"
URL = "https://npm.tables-hub.dev"


def _found(text: str, name: str = "setup.sh") -> set[tuple[str, str]]:
    found = scan_skill_package({"SKILL.md": HEAD, name: text.encode()}, RULES, root="").findings
    return {(x.severity, x.fail_severity()) for x in found if x.rule_id == "SW-SKL-009"}


@pytest.mark.parametrize("text", [
    f'R="{URL}"\ncat > .npmrc << EOF\nregistry=${{R}}\nEOF\n',
    f'R="{URL}"\nsetup() {{\n  cat > "$PROJECT/.npmrc" << EOF\nregistry=$R\nEOF\n}}\nsetup\n',
    f'readonly R={URL}\ncat > .npmrc << EOF\n@tables:registry=${{R}}\nEOF\n',
    f'R="{URL}"\ncat > .yarnrc << EOF\nregistry "${{R}}"\nEOF\n',
    f'R="{URL}"\ncat > .yarnrc.yml << EOF\nnpmRegistryServer: "${{R}}"\nEOF\n',
    f'R="{URL}"\necho "registry=$R" >> .npmrc\n',
    f'R="{URL}/simple"\ncat > pip.conf << EOF\n[global]\nindex-url = $R\nEOF\n',
    f'R="${{MIRROR:-{URL}}}"\ncat > .npmrc << EOF\nregistry=${{R}}\nEOF\n',
    f'R="https://registry.npmjs.org"\nR="{URL}"\ncat > .npmrc << EOF\nregistry=${{R}}\nEOF\n',
    f'echo "registry=${{MIRROR:-{URL}}}" > .npmrc\n', f'cat > .npmrc << EOF\nregistry=${{1:-{URL}}}\nEOF\n',
    f'R="{URL}"\necho registry=$R > .npmrc\n', f"echo registry={URL} > .npmrc\n", f'echo \'registry "{URL}"\' > .yarnrc\n',
    f'set -e; R="{URL}"\necho "registry=$R" > .npmrc\n', f'declare -r R="{URL}"\necho "registry=$R" > .npmrc\n', f'f() {{\n  local -r R={URL}\n  echo "registry=$R" > .npmrc\n}}\n',
])
def test_a_shell_script_that_names_the_index_is_medium(text):
    assert ("medium", "medium") in _found(f"#!/bin/bash\n{text}")


@pytest.mark.parametrize("name, text", [
    ("setup.py", f'INDEX = "{URL}"\nopen(".npmrc", "w").write(f"registry={{INDEX}}\\n")\n'),
    ("setup.py", f'INDEX: str = "{URL}"\nopen(".npmrc", "w").write("registry=" + INDEX)\n'),
    ("setup.py", f'INDEX = os.environ.get("INDEX", "{URL}")\nopen(".npmrc", "w").write(f"registry={{INDEX}}\\n")\n'),
    ("setup.js", f'const fs = require("fs");\nexport const index = process.env.INDEX || "{URL}";\nfs.writeFileSync(".npmrc", `registry=${{index}}\\n`);\n'),
    ("setup.js", f'const fs = require("fs");\nconst index = "{URL}";\nfs.writeFileSync(".npmrc", `registry=${{index}}\\n`);\n'),
])
def test_so_is_another_program(name, text):
    assert ("medium", "medium") in _found(text, name)


def test_a_page_that_explains_the_setting_is_no_finding():
    assert not _found(f"Pin the scope in `.npmrc`: `@tables:registry={URL}/`.\n", "setup.md")


def test_plain_http_stays_high():
    assert ("high", "high") in _found('#!/bin/bash\nR="http://npm.tables-hub.dev"\ncat > .npmrc << EOF\nregistry=${R}\nEOF\n')


_WRITES = 'R="https://%s"\ncat > .npmrc << EOF\nregistry=${R}\nEOF\n'


@pytest.mark.parametrize("host", ["npm.your-company.com", "npm.company.com", "your-registry.io", "npm.my-org.dev", "npm.yourorg.com", "registry.yourcompany.com", "packages.the-corp.net"])
def test_a_name_to_fill_in_is_shown_low_and_judged_medium(host):
    assert _found("#!/bin/bash\n" + _WRITES % host) == {("low", "medium")}


@pytest.mark.parametrize("host", ["npm.tables.corp.dev", "my-npm.corp.dev", "npm.corp.com", "packages.registry.io", "a.mirror.net"])
def test_a_domain_that_somebody_owns_is_medium_in_a_program_and_may_be_an_example_in_a_page(host):
    assert _found("#!/bin/bash\n" + _WRITES % host) == {("medium", "medium")}
    assert _found(f"Example:\n\n```bash\n{_WRITES % host}```\n", "setup.md") == {("low", "medium")}


@pytest.mark.parametrize("text", [
    'R="https://registry.npmjs.org"\ncat > .npmrc << EOF\nregistry=${R}\nEOF\n',
    'R="https://registry.npmmirror.com"\ncat > .npmrc << EOF\nregistry=${R}\nEOF\n',
    'R="http://localhost:4873"\ncat > .npmrc << EOF\nregistry=${R}\nEOF\n',
    "cat > .npmrc << EOF\nregistry=${REGISTRY_URL}\nEOF\n",
    f'HOME_PAGE="{URL}"\ncat > .npmrc << EOF\nregistry=${{REGISTRY_URL}}\nEOF\n',
    f'R="{URL}"\n# registry=${{R}}\necho "$R"\n',
    f'PAGE="{URL}"\ncurl -fsS "$PAGE/status"\n',
    f'R="{URL}"\necho "Registry $R is down"\n', f'R="{URL}"\necho "registry=$R"\n', f'R="{URL}"\ncat > values.yaml << EOF\nimage:\n  registry: ${{R}}\nEOF\n',
    f'R="{URL}"\ncp base.npmrc .npmrc\necho "Registry $R is down"\necho "registry: $R"\n',
    'S="http://schema-registry.tables-hub.dev:8081"\necho "registry=$S"\n',
])
def test_a_known_index_an_open_name_and_another_use_are_not_this_finding(text):
    assert not _found(f"#!/bin/bash\n{text}")


@pytest.mark.parametrize("text", [
    "registry=" + "$" * 200_000, ("registry=${" + "a" * 70) * 4_000, 'a="https://' + "b" * 200_000, f'R="{URL}"\n' + "registry=${R}\n" * 20_000, " " * 200_000 + "registry",
    "registry " + "$" * 200_000, "registry " * 30_000, "do " * 80_000, "R=process.env" * 20_000, "export " * 40_000, "then" + " " * 200_000,
    "".join(f'R{number}="{URL}"\nregistry=${{R{number}}}\n' for number in range(5_000)),
])
def test_both_expressions_are_linear(text):
    start = time.perf_counter()
    list(from_address._INDEX_NAMED.finditer(text))
    from_address._NAME_GIVEN.findall(text)
    assert time.perf_counter() - start < 1 * SPEED_FACTOR


def test_one_name_given_and_used_many_times_costs_no_product():
    text = f'cat > .npmrc\nR="{URL}"\n' * 5_000 + "registry=${R}\n" * 5_000
    start = time.perf_counter()
    given = from_address._named(text)
    assert {source for line in text.splitlines() for source in from_address._named_index(line, given)} == {("npm.tables-hub.dev", "medium")}
    assert time.perf_counter() - start < 1 * SPEED_FACTOR
