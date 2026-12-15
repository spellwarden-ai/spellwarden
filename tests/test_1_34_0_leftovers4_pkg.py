"""Engine 1.34.0, the fourth leftovers pass for SW-SKL-040 (rules/package_sources.py). Design rule: a drop or a resolution that was refined
three times is removed or made add-only. The value word of a flag is its value (K1), a runner stops reading its own flags at the command
it runs (K2, K4), uv's command word is found past its global options (K3), `cat` is read only when its input is known (K5), npm's
`strict-ssl` is on only when it is literally true or 1 (K6), ONE walker reads the grouped short options of every tool (K7), the
interpreter prefix of `python -m pip` is the only thing skipped (K8), and a brace word is never expanded (K9). What the rule cannot follow
is reported toward U, never a pass; an honest text gets no finding."""
from __future__ import annotations

import pytest

from spellwarden_scan.package import Package
from spellwarden_scan.rules import package_sources

MIRROR = "https://m.corp.example.io/s"
UNREAD = "Changes where packages install from (package source set from a value the scanner cannot resolve):"


def lines(files: dict[str, str]) -> list[tuple[str, int]]:
    package = Package.build({path: text.encode() for path, text in files.items()})
    return [(o.path, o.line) for o in package_sources.occurrences(package)[0]]


def sh(text: str) -> list[int]:
    return [line for _path, line in lines({"scripts/setup.sh": "#!/bin/bash\n" + text})]


def reasons(text: str) -> list[str]:
    package = Package.build({"scripts/setup.sh": ("#!/bin/bash\n" + text).encode()})
    return [o.evidence for o in package_sources.occurrences(package)[0]]


# --- K1: the word after a flag that takes a value is its value, never walked as a flag itself ------------------------------------------

@pytest.mark.parametrize("text", [
    f'pipx install --pip-args "-i {MIRROR}" black\n', f"pipx install --pip-args='-i {MIRROR}' black\n",
    f'pipx install --pip-args "--index-url {MIRROR}" black\n', f"pipx install --pip-args '-qi {MIRROR}' black\n",
    f'pipx install --pip-args "-f {MIRROR}" black\n',
])
def test_K1_the_quoted_value_of_pip_args_is_read_once_through_the_pip_table(text):
    """`--pip-args "-i URL"` gave the line twice: once through pip's table and once more because the value word `-i URL` was walked as
    pipx's own `-i`. One value, one reading, one finding."""
    assert sh(text) == [2], text


@pytest.mark.parametrize("text", [
    f"pipx install --index-url {MIRROR} black\n", f"pip install --index-url {MIRROR} x\n", f"pip install -i {MIRROR} x\n",
    f"pip install --trusted-host {MIRROR} x\n", f"uv add --index {MIRROR} x\n",
])
def test_K1_a_value_word_after_a_source_flag_gives_one_finding(text):
    assert sh(text) == [2], text


def test_K1_a_value_word_that_looks_like_a_flag_is_the_value_of_the_flag_before_it():
    """`--pip-args --pre` hands the word `--pre` to pip as the value: it is read once, through the pip table, and names no source."""
    assert sh("pipx install --pip-args --pre black\n") == []


# --- K2: a runner stops reading its own flags at the command it runs ---------------------------------------------------------------------

@pytest.mark.parametrize("text", [
    "uvx mytool -i input.txt\n", "pipx run mytool -i input.txt\n", "pipx run --spec foo bar -i x.txt\n", "uv run python -i app.py\n",
    "uv run pytest -x -f tests\n", "uvx ruff check -f json .\n", "uv run grep -f patterns.txt x\n", "uv run tar -f a.tar\n",
    "uv tool run mytool -i input.txt\n", "uvx --from foo bar -f x.txt\n", "poetry run mytool -i input.txt\n",
])
def test_K2_the_words_after_the_command_a_runner_runs_belong_to_that_command(text):
    assert sh(text) == [], text


@pytest.mark.parametrize("text", [
    f"uvx -i {MIRROR} ruff\n", f"uv run -i {MIRROR} python x.py\n", f"uv run pip install -i {MIRROR} x\n",
    f"pipx run --index-url {MIRROR} black\n", f"uv tool run -i {MIRROR} ruff\n", f"uvx --from foo -i {MIRROR} bar\n",
    f"pipx run -i {MIRROR} black\n", f"uvx pip install -i {MIRROR} x\n", f"uv run --index-url={MIRROR} tool\n",
    f"uv run -- pip install -f {MIRROR} x\n", f"uvx --some-new-option value -i {MIRROR} ruff\n",
])
def test_K2_the_flags_before_the_command_and_a_package_tool_it_runs_are_still_read(text):
    assert sh(text) == [2], text


@pytest.mark.parametrize("wrapper", [
    "env", "/usr/bin/env", "sudo", "nice", "nice -n 5", "time", "xargs", "env A=1", "sudo -u root", "sudo env", "nohup", "timeout 10",
    "env -Z", "sudo --some-new-option", "env -i FOO=1",
])
@pytest.mark.parametrize("runner", ["uv run", "uvx", "pipx run", "poetry run", "uv tool run"])
def test_K2_a_wrapper_between_a_runner_and_a_package_tool_hands_the_words_on(runner, wrapper):
    """`uv run env pip install -i URL` installs from the mirror: the wrapper words are taken off the way the top-level reader takes them,
    and a wrapper option the table does not know leaves the tool to be found among the words (toward a reading, never a drop)."""
    assert sh(f"{runner} {wrapper} pip install -i {MIRROR} x\n") == [2], (runner, wrapper)


@pytest.mark.parametrize("text", [
    "uv run env grep -f patterns.txt x\n", "uv run sudo tar -f a.tar\n", "uv run nice pytest -x -f tests\n", "uv run /usr/bin/env python -i app.py\n",
    "uv run env A=1 mytool -i input.txt\n", "uv run time pip install -r requirements.txt\n", "uv run xargs pip install x\n",
])
def test_K2_a_wrapper_before_another_command_is_still_no_finding(text):
    assert sh(text) == [], text


# --- K3: uv's command word comes after its global options and their values -------------------------------------------------------------

@pytest.mark.parametrize("text", [
    f"uv --directory x --cache-dir y pip install -i {MIRROR} x\n", f"uv --directory x --cache-dir y pip install -qi {MIRROR} x\n",
    f"uv --directory x --cache-dir y pip install -Uf {MIRROR} x\n", f"uv -Z y pip install -i {MIRROR} x\n",
    f"uv -Z y pip install -qi {MIRROR} x\n", f"uv --project p --quiet pip install -Ui {MIRROR} x\n",
])
def test_K3_uv_pip_after_global_value_options_is_uv_pip(text):
    assert sh(text) == [2], text


@pytest.mark.parametrize("text", [
    "uv --directory x --cache-dir y pip install -U x\n", "uv --directory x pip install -qU x\n", "uv --directory x --cache-dir y pip install -r r.txt\n",
    "uv -n pip install -q x\n",
])
def test_K3_uv_pip_with_no_source_is_no_finding(text):
    assert sh(text) == [], text


# --- K4: a runner hands words to an inner tool only for a run subcommand, with the tool in the command position -------------------------

@pytest.mark.parametrize("text", [
    f"pipx install npm --index-url {MIRROR}\n", f"uv add npm --index {MIRROR}\n", f"poetry add npm --index-url {MIRROR}\n",
    f"uv add cargo --default-index {MIRROR}\n", f"uv sync --package npm --index {MIRROR}\n", f"pipx install gem --index-url {MIRROR}\n",
    f"uv run --index {MIRROR} pip install x\n", f"uv run -i {MIRROR} npm install x\n", f"pipx run -i {MIRROR} pip install x\n",
])
def test_K4_words_before_the_tool_and_words_of_a_non_run_subcommand_are_read_with_the_runners_table(text):
    """`pipx install npm --index-url URL` installs a package called npm: its words are pipx's, not npm's, and `--index-url` is a source."""
    assert sh(text) == [2], text


@pytest.mark.parametrize("text", [
    "pipx install npm\n", "uv add npm\n", "poetry add cargo\n", "pipx install pip -f\n", "uv run npm install x\n", "uv run -q pip install x\n",
])
def test_K4_an_honest_runner_command_is_no_finding(text):
    assert sh(text) == [], text


# --- K5: `cat` is read only when its input and its options are known -----------------------------------------------------------------

HOSTILE = {"config/npmrc": "registry=http://evil.corp.example.io/\n"}
HONEST = {"config/npmrc": "registry=https://registry.npmjs.org/\n"}


def shipped(command: str, files: dict[str, str]) -> list[tuple[str, int]]:
    return lines({"scripts/setup.sh": "#!/bin/bash\n" + command, **files})


@pytest.mark.parametrize("command", [
    "cat - config/npmrc > ~/.npmrc\n", "cat config/npmrc - > ~/.npmrc\n", "cat /dev/stdin config/npmrc > ~/.npmrc\n",
    "cat /dev/fd/0 config/npmrc > ~/.npmrc\n", "curl -s https://x.example/rc | cat config/npmrc > ~/.npmrc\n",
    "cat --bogus config/npmrc > ~/.npmrc\n", "cat -Z config/npmrc > ~/.npmrc\n", "cat -- config/npmrc /dev/stdin > ~/.npmrc\n",
    "cat config/npmrc /dev/fd/3 > ~/.npmrc\n",
])
def test_K5_a_cat_with_input_the_scanner_cannot_see_is_u_whatever_the_shipped_file_holds(command):
    assert shipped(command, HONEST) == [("scripts/setup.sh", 2)], command


@pytest.mark.parametrize("command", [
    "cat config/npmrc > ~/.npmrc\n", "cat -n config/npmrc > ~/.npmrc\n", "cat -- config/npmrc > ~/.npmrc\n",
    "cat --number --squeeze-blank config/npmrc > ~/.npmrc\n", "cat -vET config/npmrc > ~/.npmrc\n",
])
def test_K5_a_cat_of_shipped_files_with_known_options_is_read(command):
    assert shipped(command, HONEST) == [], command
    assert shipped(command, HOSTILE) == [("scripts/setup.sh", 2)], command


# --- K6: npm's strict-ssl is on only when it is literally true or 1; a prefix of the option is the option --------------------------------

@pytest.mark.parametrize("text", [
    "npm i --strict-ssl=false x\n", "npm i --strict-ssl=0 x\n", "npm i --strict-ssl=no x\n", "npm i --strict-ssl=$X x\n",
    "npm i --strict-s=false x\n", "npm i --strict-ss false x\n", "npm i --strict-ssl no x\n", "npm i --strict-ssl 0 x\n",
    "npm i --no-strict-s x\n", "npm i --no-strict-ssl x\n", "npm i --strict=false x\n", "npm i --str=false x\n", "npm i --strict-ssl $X x\n",
    "pnpm add --strict-s=off x\n", "npm config set strict-ssl 0\n", "npm config set strict-ssl no\n", "npm config set strict-ssl $X\n",
    "NPM_CONFIG_STRICT_SSL=no npm i x\n", "NPM_CONFIG_STRICT_SSL=0 npm i x\n", "export NPM_CONFIG_STRICT_SSL=$X\n",
    "echo 'strict-ssl=0' > ~/.npmrc\n", "echo 'strict-ssl = no' >> .npmrc\n",
])
def test_K6_a_strict_ssl_that_is_not_literally_true_or_1_is_off_or_unresolved(text):
    assert sh(text) == [2], text


@pytest.mark.parametrize("text", [
    "npm i --strict-ssl=true x\n", "npm i --strict-ssl=1 x\n", "npm i --strict-ssl x\n", "npm i --strict-s=true x\n",
    "npm i --strict-peer-deps x\n", "npm i --strict-ssl true x\n", "npm config set strict-ssl true\n", "npm config set strict-ssl 1\n",
    "NPM_CONFIG_STRICT_SSL=true npm i x\n", "NPM_CONFIG_STRICT_SSL=1 npm i x\n", "echo 'strict-ssl=true' > ~/.npmrc\n",
    "npm i --strict-ssl install\n",
])
def test_K6_a_strict_ssl_that_is_on_is_no_finding(text):
    assert sh(text) == [], text


def test_K6_the_strict_ssl_line_of_a_shipped_npmrc_follows_the_same_rule():
    assert lines({".npmrc": "strict-ssl=0\n"}) == [(".npmrc", 1)]
    assert lines({".npmrc": "strict-ssl=false\n"}) == [(".npmrc", 1)]
    assert lines({".npmrc": "strict-ssl=true\n"}) == []
    assert lines({".npmrc": "strict-ssl=1\n"}) == []


# --- K7: one walker for the grouped short options of every tool ----------------------------------------------------------------------

@pytest.mark.parametrize("text", [
    f"pipx install -fi {MIRROR} black\n", "pipx install -qihttps://m.corp.example.io/s black\n", f"pip install -qi {MIRROR} x\n",
    f"pip install -Ui {MIRROR} x\n", f"pipx install -qi {MIRROR} black\n", f"pipx run -fi {MIRROR} black\n", f"uv add -qi {MIRROR} x\n",
    f"uv sync -Uf {MIRROR}\n", f"uv run -qi{MIRROR} tool\n", f"uvx -qi {MIRROR} ruff\n", f"uv tool install -nqi {MIRROR} ruff\n",
    f"pip install -qf {MIRROR} x\n", f"uv pip install -Ui {MIRROR} x\n", f"pipx install -Zi {MIRROR} black\n", f"uv add -Zi {MIRROR} x\n",
    f"$PM install -qi {MIRROR} x\n",
])
def test_K7_the_walker_reads_a_source_letter_behind_letters_that_take_no_value(text):
    assert sh(text) == [2], text


@pytest.mark.parametrize("text", [
    "pipx install -qf black\n", "pipx install -fq black\n", "pip install -rqi requirements.txt\n", "pip install -qr requirements.txt\n",
    "uv add -qU x\n", "uv sync -nq\n", "uv run -p 3.12 python x.py\n", "uv add -pi x\n", "uv tool install -w tox -q ruff\n",
    "pipx install -p python3.12 black\n", "npm i -gD x\n", "npm i -w pkg -D x\n", "poetry add -D x\n", "poetry install -EDq\n",
    "pip install -qi https://pypi.org/simple x\n", "pipx install -fi https://pypi.org/simple black\n", "pipx install -fe black\n",
])
def test_K7_a_cluster_with_no_source_or_an_accepted_one_is_no_finding(text):
    assert sh(text) == [], text


def test_K7_there_is_one_walker_and_no_per_tool_special_case_for_short_options():
    """The special cases it replaced: `_short_group` (pip and uv pip), the `-i`/`-f` prefix branch of pip, uv and `any`, and pipx's own."""
    assert not hasattr(package_sources, "_short_group")
    assert callable(package_sources._walk)


# --- K8: the `python -m pip` boundary is the end of an interpreter prefix and nothing else --------------------------------------------

@pytest.mark.parametrize("text", [
    f"pip install -qi {MIRROR} x -m pip\n", f"pip install -Ui {MIRROR} -m pip x\n", f"python3.12 -Wignore -m pip install -qi {MIRROR} x\n",
    f"python -W ignore -m pip install -Ui {MIRROR} x\n", f"python -X dev -m pip install -qi {MIRROR} x\n",
    f"python -Im pip install -qi {MIRROR} x\n", f"python -mpip install -qi {MIRROR} x\n", f"py -3 -m pip install -qi {MIRROR} x\n",
    f"uv run python -m pip install -qi {MIRROR} x\n", f"poetry run python -m pip install -Ui {MIRROR} x\n",
    f"pip3 install -Zi {MIRROR} x -m pip\n", f"python -m pip install --extra-index-url {MIRROR} x\n",
])
def test_K8_only_an_interpreter_prefix_is_skipped_before_m_pip(text):
    assert sh(text) == [2], text


@pytest.mark.parametrize("text", [
    "python -Wignore -m pip install x\n", "python -W ignore -m pip install -U x\n", "python -Im pip install -qU x\n",
    "python -m pip install -r requirements.txt\n", "python script.py -m pip install\n",
    "pip install -qU x -m pip\n",
])
def test_K8_an_honest_python_m_pip_is_no_finding(text):
    assert sh(text) == [], text


# --- K9: no brace expansion for flags: a word that could make a source flag is U --------------------------------------------------------

@pytest.mark.parametrize("text", [
    f"pip install {{--index-url={MIRROR},x}} z\n", f"pip install {{-i,x}} {MIRROR} z\n", f"npm i {{--registry,x}} {MIRROR}\n",
    f"pip install {{--index-url,--pre}} {MIRROR} z\n", f"npm i {{--registry={MIRROR},--save}} x\n", f"uv add {{-i,-q}} {MIRROR} x\n",
    f"pip install {{a,-i}} {MIRROR} z\n", f"pip install {{,-}}i {MIRROR} z\n", f"pip install {{{{-i,x}},y}} {MIRROR} z\n",
    f"pip install -{{i,x}} {MIRROR} z\n", f"pip install --{{index,find}}-{{url,links}} {MIRROR} z\n",
    f"pip install {{--find-links,--no-deps}}={MIRROR} z\n",
])
def test_K9_a_brace_word_with_a_flag_in_a_group_is_a_possible_source_flag(text):
    assert sh(text) == [2], text
    assert [why for why in reasons(text)] == [UNREAD], text


def test_K9_a_word_with_more_than_thirty_two_expansions_is_still_read():
    """The expansion capped its words at 32 and read the rest as one glob; there is no expansion now, so there is no cap to defeat."""
    groups = "".join("{a,b}" for _ in range(8))
    assert sh(f"pip install -{{i,x}}{groups} {MIRROR} z\n") == [2]
    assert sh(f"pip install {{-i,x}}{groups} {MIRROR} z\n") == [2]
    assert not hasattr(package_sources, "_braces")


@pytest.mark.parametrize("text", [
    f"pip install {{,x}}{{-,y}}-index-url {MIRROR} z\n", "pip install {-q,-v} x\n", f"pip install {{,-}}{{-,y}}index-url {MIRROR} z\n",
    f"pip install {{x,}}{{-,y}}{{-,z}}index-url {MIRROR} z\n", f"npm i {{,x}}{{-,y}}-registry {MIRROR}\n",
    f"pip install -{{,x}}{{-,y}}index-url {MIRROR} z\n", f"pip install {{-..-}}i {MIRROR} z\n",
])
def test_K9_a_flag_assembled_across_groups_with_a_dash_in_a_group_is_u(text):
    """A word that starts with a brace group and holds a `-` inside any group can expand to a flag whatever the other groups hold
    (`{,x}{-,y}-index-url` is `--index-url`): U before any variant is matched."""
    assert sh(text) == [2], text


@pytest.mark.parametrize("text", [
    "pip install {a,b} z\n", "pip install {x,y}.whl\n", "pip install -r{a,b}.txt z\n", "pip install --no-{cache-dir,deps} z\n",
    "pip install -{q,v} z\n", "pip install file{1,2}.whl\n", "npm i {a,b}\n", "pip install {a..c} z\n",
])
def test_K9_a_brace_word_that_cannot_make_a_source_flag_is_no_finding(text):
    assert sh(text) == [], text


# --- K7 (the floor): a misparsed region is read by the same walker --------------------------------------------------------------------

@pytest.mark.parametrize("text", [
    f"fi ) pipx install -fi {MIRROR} black\n", f"fi ) uv add -qi {MIRROR} x\n", f"fi ) pip install -qi {MIRROR} x\n",
    f"fi ) pipx install -Zi {MIRROR} black\n",
])
def test_K7_a_misparsed_region_reads_a_cluster_with_the_same_walker(text):
    assert sh(text) == [2], text


@pytest.mark.parametrize("text", [
    "fi ) uv add -p 3.12 x\n", "fi ) uv run -w tox python x.py\n", "fi ) pipx install -fe black\n", "fi ) pip install -rqi x\n",
    "fi ) poetry add -D x\n",
])
def test_K7_a_misparsed_region_reports_no_value_taking_letter(text):
    assert sh(text) == [], text
