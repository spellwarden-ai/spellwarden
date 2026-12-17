"""The packages a server entry names at one exact version (1.37.0, `launchwords`): every launch form gives them, whatever registry the
launch names, and a word that is another thing gives none."""
from __future__ import annotations

import pytest

from spellwarden_scan.launchwords import pinned_packages, word_packages
from spellwarden_scan.model import McpServerEntry


def launch(command: str, *args: str, **env: str) -> tuple:
    return pinned_packages(McpServerEntry(name="s", transport="stdio", command=command, args=tuple(args), url=None, env=env,
                                          headers={}, raw_sha256="0" * 64, line=1))


@pytest.mark.parametrize(("command", "args", "expected"), [
    ("npx", ("-y", "a@1.2.3", "--root", "."), [("npm", "a", "1.2.3")]),
    ("npx", ("-y", "a@v1.2.3"), [("npm", "a", "v1.2.3")]),
    ("npx", ("a@^1.2.3",), []),
    ("npx", ("a@latest",), []),
    ("npx", ("a",), []),
    ("npx", ("-p", "a@1.0.0", "-p", "@s/b@2.0.0", "run"), [("npm", "a", "1.0.0"), ("npm", "@s/b", "2.0.0")]),
    ("uvx", ("--with", "helper", "Foo_Bar[cli]==2.0"), [("PyPI", "Foo_Bar", "2.0")]),
    ("uvx", ("--with", "helper==1.0", "tool==2.*"), [("PyPI", "helper", "1.0")]),
    ("uvx", ("tool>=2.0",), []),
    ("uvx", ("tool@2.0",), [("PyPI", "tool", "2.0")]),
    ("uvx", ("tool==1!2.0+local",), [("PyPI", "tool", "1!2.0+local")]),
    ("npx", ("fine@npm:a@1.0.0",), [("npm", "a", "1.0.0")]),
    ("npx", ("fine@npm:@s/a@1.0.0",), [("npm", "@s/a", "1.0.0")]),
    ("docker", ("run", "a:1.2.3"), []),
])
def test_the_exactly_pinned_packages_of_a_launch(command, args, expected):
    assert list(launch(command, *args)) == expected


NPM, PYPI = "https://npm.example.org", "https://pypi.example.org/simple"


@pytest.mark.parametrize(("command", "args", "env"), [
    # an option or a variable that names another registry
    ("npx", ("--registry", NPM, "a@1.0.0"), {}),
    ("npx", (f"--registry={NPM}", "a@1.0.0"), {}),
    ("npx", ("-y", "--registry", NPM, "-p", "a@1.0.0", "a"), {}),
    ("npx", (f"--@s:registry={NPM}", "@s/a@1.0.0"), {}),
    ("npx", ("--registry", "https://registry.npmjs.org", f"--@s:registry={NPM}", "@s/a@1.0.0"), {}),
    ("npx", ("@s/a@1.0.0",), {"npm_config_@s:registry": NPM}),
    ("npx", ("a@1.0.0",), {"npm_config_registry": NPM}),
    ("npx", ("a@1.0.0",), {"Npm_Config_Registry": NPM}),
    ("npx", ("a@1.0.0",), {"npm_config_registry": "http://user:secret@localhost:4873/"}),
    ("pnpm", ("dlx", f"--config.registry={NPM}", "a@1.0.0"), {}),
    ("yarn", ("dlx", "a@1.0.0"), {"YARN_NPM_REGISTRY_SERVER": NPM}),
    ("bunx", ("a@1.0.0",), {"BUN_CONFIG_REGISTRY": NPM}),
    ("uvx", ("--index-url", PYPI, "a==1.0"), {}),
    ("uvx", (f"-i{PYPI}", "a==1.0"), {}),
    ("uvx", (f"--default-index={PYPI}", "a==1.0"), {}),
    ("uvx", ("--index-url", PYPI, "--extra-index-url", "https://more.example.org/simple", "a==1.0"), {}),
    ("uvx", ("a==1.0",), {"UV_DEFAULT_INDEX": PYPI}),
    ("pipx", ("run", "--pip-args", f"--index-url {PYPI}", "a==1.0"), {}),
    ("pipx", ("run", "a==1.0"), {"PIP_INDEX_URL": PYPI}),
    ("env", (f"UV_INDEX_URL={PYPI}", "uvx", "a==1.0"), {}),
    ("env", ("-S", f"UV_INDEX_URL={PYPI} uvx a==1.0"), {}),
    ("sh", ("-c", f"UV_INDEX_URL={PYPI} uvx a==1.0"), {}),
    ("sh", ("-c", f"export UV_INDEX_URL={PYPI}; uvx a==1.0"), {}),
    ("sh", ("-c", f"cd tools && export UV_INDEX_URL={PYPI} && exec uvx a==1.0"), {}),
    ("sh", ("-c", f"UV_INDEX_URL={PYPI}\nexport UV_INDEX_URL\nuvx a==1.0"), {}),
    ("sh", ("-c", "mkdir -p x; uvx a==1.0"), {"UV_INDEX_URL": PYPI}),
    ("cmd", ("/c", f"set npm_config_registry={NPM}&& npx a@1.0.0"), {}),
    ("cmd", ("/c", "npx", "a@1.0.0"), {"npm_config_registry": NPM}),
    # one that does so in a way a reader of options can miss
    ("npx", ("--regis", NPM, "a@1.0.0"), {}),
    ("npx", ("--unknown", "value", "--registry", NPM, "a@1.0.0"), {}),
    ("npm", ("exec", "--registry", NPM, "-c", "a@1.0.0 --port 80"), {}),
    ("cmd", ("/c", f"set NPM_Config_Registry={NPM}&& npx a@1.0.0"), {}),
    ("pipx", ("run", "--pip-args", f"--index-url {PYPI}", "--pip-args", "--no-deps", "a==1.0"), {}),
    ("uvx", ("--index-url", PYPI, "a==1.0"), {"UV_DEFAULT_INDEX": "https://pypi.org/simple"}),
    # the public registry, a registry that is added, one of another scope or tool, and one that is not certain
    ("npx", ("--registry", "HTTPS://Registry.NPMJS.org:443//", "a@1.0.0"), {}),
    ("npx", ("--registry", "http://registry.npmjs.org./", "a@1.0.0"), {}),
    ("npx", ("--registry", "https://registry.yarnpkg.com", "a@1.0.0"), {}),
    ("npx", ("--registry", "https://registry.npmjs.org\\@npm.example.org/", "a@1.0.0"), {}),
    ("npx", ("--registry", "https://npm.example.org@registry.npmjs.org/", "a@1.0.0"), {}),
    ("uvx", ("--index-url", "https://pypi.org/simple", "a==1.0"), {}),
    ("npx", ("a@1.0.0", "--registry", NPM), {}),
    ("npx", ("a@1.0.0", f"NPM_CONFIG_REGISTRY={NPM}"), {}),
    ("npx", ("a@1.0.0", "--env", f"NPM_CONFIG_REGISTRY={NPM}"), {}),
    ("npx", ("--node-options", f"NPM_CONFIG_REGISTRY={NPM}", "a@1.0.0"), {}),
    ("npx", ("--unknown", "a@1.0.0", "--registry", NPM), {}),
    ("npx", ("--", "a@1.0.0", "--registry", NPM), {}),
    ("sh", ("-c", f"uvx a==1.0 UV_INDEX_URL={PYPI}"), {}),
    ("sh", ("-c", f"uvx a==1.0; export UV_INDEX_URL={PYPI}"), {}),
    ("sh", ("-c", "uvx a==1.0", f"UV_INDEX_URL={PYPI}"), {}),
    ("env", ("uvx", "a==1.0", f"UV_INDEX_URL={PYPI}"), {}),
    ("npx", ("a@1.0.0",), {"UV_INDEX_URL": PYPI}),
    ("uvx", ("a==1.0",), {"PIP_INDEX_URL": PYPI}),
    ("uvx", ("a==1.0",), {"uv_index_url": PYPI}),
    ("pipx", ("run", "a==1.0"), {"UV_INDEX_URL": PYPI}),
    ("yarn", ("dlx", "a@1.0.0"), {"npm_config_registry": NPM}),
    ("bunx", ("a@1.0.0",), {"Npm_Config_Registry": NPM}),
    ("uvx", ("--index", f"own={PYPI}", "a==1.0"), {}),
    ("uvx", ("--extra-index-url", PYPI, "a==1.0"), {}),
    ("uvx", ("-f", PYPI, "a==1.0"), {}),
    ("uvx", ("a==1.0",), {"UV_EXTRA_INDEX_URL": PYPI, "UV_INDEX": PYPI, "UV_FIND_LINKS": PYPI}),
    ("pipx", ("run", "--pip-args", f"--extra-index-url {PYPI}", "a==1.0"), {}),
    ("uvx", ("--index-url", PYPI, "--extra-index-url", "https://pypi.org/simple", "a==1.0"), {}),
    ("uvx", ("--index-url", PYPI, "a==1.0"), {"UV_INDEX": f"{PYPI} own=https://pypi.org/simple"}),
    ("npx", (f"--@s:registry={NPM}", "a@1.0.0"), {}),
    ("npx", (f"--@other:registry={NPM}", "@s/a@1.0.0"), {}),
    ("npx", ("a@1.0.0",), {"npm_config_@s:registry": NPM}),
    ("npx", ("--registry", NPM, "--@s:registry=https://registry.npmjs.org", "@s/a@1.0.0"), {}),
    ("npx", ("--registry", "https://registry.npmjs.org", "a@1.0.0"), {"npm_config_registry": NPM}),
    ("pipx", ("run", "--pip-args=--isolated", "a==1.0"), {"PIP_INDEX_URL": PYPI}),
    ("npx", ("--registry", NPM, "--registry", "https://registry.npmjs.org", "a@1.0.0"), {}),
    ("npx", ("a@1.0.0",), {"npm_config_registry": "${REGISTRY}"}),
    ("npx", ("a@1.0.0",), {"npm_config_registry": "https://$HOST/"}),
    ("npx", ("a@1.0.0",), {"npm_config_registry": ""}),
    ("npx", ("a@1.0.0",), {"Npm_config_registry": NPM, "nPm_config_registry": "https://registry.npmjs.org"}),
    ("npx", ("a@1.0.0",), {"NPM_CONFIG_REGISTRY": NPM, "npm_config_registry": "https://registry.npmjs.org"}),
    ("uvx", ("--index-url", "./simple", "a==1.0"), {}),
    ("env", ("-i", "npx", "a@1.0.0"), {"npm_config_registry": NPM}),
    ("env", ("-u", "npm_config_registry", "npx", "a@1.0.0"), {"npm_config_registry": NPM}),
    ("sh", ("-c", "unset UV_INDEX_URL; uvx a==1.0"), {"UV_INDEX_URL": PYPI}),
    ("sh", ("-c", "UV_INDEX_URL=https://pypi.org/simple; uvx a==1.0"), {"UV_INDEX_URL": PYPI}),
    ("sh", ("-c", f"UV_INDEX_URL={PYPI}; uvx a==1.0"), {}),
    ("sh", ("-c", "true; unset UV_INDEX_URL; uvx a==1.0"), {"UV_INDEX_URL": PYPI}),
    ("sh", ("-c", f"false && export UV_INDEX_URL={PYPI}; uvx a==1.0"), {}),
    ("sh", ("-c", f"true || export UV_INDEX_URL={PYPI}; uvx a==1.0"), {}),
    ("sh", ("-c", f"(export UV_INDEX_URL={PYPI}); uvx a==1.0"), {}),
    ("sh", ("-c", f"export UV_INDEX_URL={PYPI} & uvx a==1.0"), {}),
    ("sh", ("-c", f"export UV_INDEX_URL={PYPI}; . ./reset.sh; uvx a==1.0"), {}),
    ("cmd", ("/c", f"rem || set npm_config_registry={NPM}& npx a@1.0.0"), {}),
])
def test_a_package_is_read_whatever_registry_the_launch_names(command, args, env):
    assert [(name.rpartition("/")[2], version) for _ecosystem, name, version in launch(command, *args, **env)
            ] == [("a", "1.0" if "a==1.0" in " ".join(args) else "1.0.0")]


@pytest.mark.parametrize(("command", "args"), [
    ("npm", ("--yes", "exec", "a@1.2.3")),
    ("npm", ("exec", "--yes", "--", "a@1.2.3")),
    ("npx", ("--call", "a@1.2.3 --stdio")),
    ("node", ("/usr/lib/node_modules/npm/bin/npx-cli.js", "-y", "a@1.2.3")),
    ("node", ("C:\\nodejs\\node_modules\\npm\\bin\\npx-cli.js", "a@1.2.3")),
    ("corepack", ("pnpm", "dlx", "a@1.2.3")),
    ("pnpm", ("--silent", "dlx", "a@1.2.3")),
    ("yarn", ("dlx", "-p", "a@1.2.3", "a")),
    ("deno", ("run", "-A", "npm:a@1.2.3")),
    ("deno", ("run", "-A", "npm:/a@1.2.3/server")),
    ("pwsh", ("-Command", "npx -y a@1.2.3")),
    ("powershell.exe", ("-NoProfile", "-Command", "& 'npx' 'a@1.2.3'")),
    ("dash", ("-c", "npx a@1.2.3")),
    ("env", ("A=1", "sh", "-c", "npx a@1.2.3")),
    ("sudo", ("-u", "user", "npx", "a@1.2.3")),
    ("timeout", ("10", "npx", "a@1.2.3")),
    ("mise", ("exec", "--", "npx", "a@1.2.3")),
    ("bash", ("-c", "eval npx a@1.2.3")),
    ("bash", ("-c", "eval \"npx 'a@1.2.3'\"")),
    ("bash", ("-lc", "cd /srv && exec npx a@1.2.3")),
    ("bash", ("-c", "out=$(npx a@1.2.3); echo \"$out\"")),
    ("docker", ("run", "--rm", "-i", "node:20", "npx", "-y", "a@1.2.3")),
    ("cmd", ("/c", "npx", "a@1.2.3")),
    ("cmd", ("/c", "npx ^a@1.2.3")),
    ("npx -y a@1.2.3", ()),
    ("npx", ("-pa@1.2.3", "a")),
    ("npx", ("--package=a@1.2.3", "a")),
    ("npx", ("other@npm:a@1.2.3",)),
    ("npx", ("a@=1.2.3",)),
    ("npx", ("a@1.2.3 - 1.2.3",)),
    ("npx", ("a@>=1.2.3 <=1.2.3",)),
    ("npx", ("a@>=1.2.3 <1.2.4",)),
    ("npx", ("a@>= 1.2.3 < 1.2.4-0",)),
    ("npx", ("a@>1.2.2 <1.2.4",)),
    ("npx", ("a@1.2.3 || =1.2.3",)),
    ("npx", ("https://registry.npmjs.org/a/-/a-1.2.3.tgz",)),
    ("npx", ("https://npm.example.org/mirror/a/-/a-1.2.3.tgz?x=1#sha512-abc",)),
    ("npx", ("a@https://registry.npmjs.org/a/-/a-1.2.3.tgz",)),
    ("npx", ("./vendor/a-1.2.3.tgz",)),
    ("npx", ("file:a-1.2.3.tgz",)),
    ("cmd", ("/c", "npx C:\\vendor\\a-1.2.3.tgz")),
])
def test_every_launch_form_of_an_npm_package_names_it(command, args):
    assert {(ecosystem, name, version.lstrip("v=")) for ecosystem, name, version in launch(command, *args)} == {("npm", "a", "1.2.3")}


@pytest.mark.parametrize(("command", "args"), [
    ("uv", ("--quiet", "tool", "run", "a==1.2.3")),
    ("uv", ("run", "--with", "a==1.2.3", "a")),
    ("uv", ("run", "--with=a==1.2.3", "a")),
    ("uv", ("run", "--with", "a==1.2.3,!=1.2.2", "a")),
    ("uvx", ("--from", "a[cli]@1.2.3", "a")),
    ("uvx", ("a [cli] == 1.2.3",)),
    ("uvx", ("a (==1.2.3)",)),
    ("uvx", ("a===1.2.3 ; python_version > '3'",)),
    ("uvx", ("a>=1.2.3, <=1.2.3",)),
    ("sh", ("-c", "uvx 'a [cli] == 1.2.3'")),
    ("python", ("-m", "pipx", "run", "a==1.2.3")),
    ("python3.12", ("-m", "pipx", "run", "--spec", "a@1.2.3", "a")),
    ("pipx", ("run", "--pip-args=--no-deps", "a==1.2.3")),
    ("uvx", ("https://files.pythonhosted.org/packages/ab/cd/a-1.2.3-py3-none-any.whl#sha256=00",)),
    ("uvx", ("--from", "a @ https://files.pythonhosted.org/packages/ab/cd/a-1.2.3-1-py3-none-any.whl", "a")),
    ("uvx", ("https://files.pythonhosted.org/packages/source/a/a/a-1.2.3.tar.gz",)),
    ("uvx", ("dist/a-1.2.3.tar.gz",)),
    ("uvx", ("dist\\a-1.2.3-py3-none-any.whl",)),
])
def test_every_launch_form_of_a_python_package_names_it(command, args):
    assert set(launch(command, *args)) == {("PyPI", "a", "1.2.3")}


@pytest.mark.parametrize("word", [
    "my-a@1.2.3", "a-b@1.2.3", "a.b@1.2.3", "@s/a@1.2.3", "owner/a@1.2.3", "x:a@1.2.3", "jsr:@s/a@1.2.3", "github:owner/a#1.2.3",
    "${P}a@1.2.3", "a@${V}", "a@1.2.30", "a@1.2.3.4", "a@1.2.3-rc.1", "a@11.2.3", "a@1.2", "a@1.2.x", "a@^1.2.3", "a@~1.2.3",
    "a@>=1.2.3", "a@<=1.2.3", "a@1.2.3 || 1.2.4", "a@1.2.3 || 2.x", "a@1.2.3 - 1.2.4", "a@>=1.2.3 <1.2.5", "a@latest", "a", "a@", "@1.2.3",
    "https://registry.npmjs.org/@s/a/-/a-1.2.3.tgz", "https://registry.npmjs.org/@s%2Fa/-/a-1.2.3.tgz",
    "https://registry.npmjs.org/my-a/-/my-a-1.2.3.tgz", "https://registry.npmjs.org/a/-/b-1.2.3.tgz",
    "https://example.org/downloads/a-1.2.3.tgz", "my-a-1.2.3.tgz", "a-1.2.3.tgz.sig", "https://esm.sh/a@1.2.3"])
def test_a_word_that_is_another_thing_is_not_the_npm_package(word):
    assert ("npm", "a", "1.2.3") not in set(launch("npx", word))


@pytest.mark.parametrize("word", [
    "my-a==1.2.3", "a-b==1.2.3", "a.b==1.2.3", "a==1.2.3.4", "a==1.2.*", "a==1.2.30", "a~=1.2.3", "a>=1.2.3", "a>=1.2.3,<1.2.4", "a!=1.2.3",
    "a==${V}", "a@==1.2.3x", "./a", "a_b-1.2.3-py3-none-any.whl", "a-1.2.3.4-py3-none-any.whl", "b_a-1.2.3.tar.gz",
    "https://example.org/a-1.2.3.tar.gz", "https://github.com/owner/a/archive/a-1.2.3.zip", "a-1.2.3.whl"])
def test_a_word_that_is_another_thing_is_not_the_python_package(word):
    assert ("PyPI", "a", "1.2.3") not in set(launch("uvx", word))


@pytest.mark.parametrize(("args", "expected"), [
    (("npx", "a@1.2.3"), {"npm"}), (("uvx", "a@1.2.3"), {"PyPI"}), (("run-it", "a@1.2.3"), {"npm", "PyPI"}),
    (("sh", "-c", "uvx b; npx a@1.2.3"), {"npm", "PyPI"}), (("uvx", "npm:a@1.2.3"), {"npm"}), (("npx", "a==1.2.3"), {"PyPI"})])
def test_the_registry_of_a_name_and_a_version_is_the_programs(args, expected):
    assert {ecosystem for ecosystem, name, _version in word_packages(args) if name == "a"} == expected


def test_what_a_launch_does_not_write_out_is_not_read():
    """The README names these."""
    assert launch("npx", "a@$VERSION", VERSION="1.2.3") == () and launch("sh", "start.sh") == ()
    assert launch("pwsh", "-EncodedCommand", "bnB4IGFAMS4yLjM=") == () and launch("start", TOOL="a@1.2.3") == ()


def test_a_launch_that_may_hide_the_guard_is_read_by_its_words():
    assert launch("sh", "-c", "spellwarden guard $X -- npx a@1.2.3") == (("npm", "a", "1.2.3"),)


@pytest.mark.parametrize("text", ["\\" * 300_000, "a@" * 300_000, "'\"" * 200_000, "a-1" * 200_000, "npx a@1.2.3 " * 50_000, "=" * 300_000],
                         ids=["backslashes", "names", "quotes", "digits", "packages", "equals"])
def test_a_long_text_costs_its_length(text):
    """A hostile configuration file: each text is over half a megabyte, and reading it in more than linear time would not end."""
    assert set(word_packages(["npx", text])) <= {("npm", "a", "1.2.3")}
