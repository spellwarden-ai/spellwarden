"""Engine 1.34.0 (text reading model spec 3.1, the reading map): every script file, whole-name script and fenced block has exactly
one reading, and a text read through another layout keeps the rows of its file, so a node's row is the line of the file."""
from __future__ import annotations

from conftest import make_package

from spellwarden_scan.package import Package
from spellwarden_scan.rules import textmap

FILES = {
    "Makefile": "all:\n\t@echo $$HOME\n\t-env\n",
    "Dockerfile": 'FROM base\nRUN pip install \\\n  foo\nRUN ["sh", "-c", "env"]\nENV A=1 B=2\nENV P http://x/y\nARG X=3\n',
    "Procfile": "web: gunicorn app\nworker: env\n",
    "SKILL.md": "# t\n```console\n$ env\noutput\n```\n```python\nprint(1)\n```\n```powershell\nGet-ChildItem env:\n```\n"
                "```\npip install x\n```\n```json\n{}\n```\n",
    "run": "#!/usr/bin/env python3\nprint(1)\n",
    "tool": "#!/usr/bin/env node\nconsole.log(1)\n",
    "plain": "echo hi\n",
    "a.sh": "env\n", "b.ps1": "gci env:\n", "c.rb": "p ENV\n", "d.pl": "print 1;\n", "e.ts": "const a: number = 1;\n",
    ".envrc": "export A=1\n", "justfile": "build:\n\tnpm i\n", "conf.json": "{}\n",
}


def _sources() -> dict[tuple[str, str], textmap.Source]:
    package = Package.build(make_package(FILES), executable_paths=["run", "tool", "plain"])
    found: dict[tuple[str, str], textmap.Source] = {}
    for source in textmap.sources(package):
        found.setdefault((source.path, source.via or source.lang), source)  # the first reading of a text is the certain one
    return found


def test_each_reading_of_the_map_is_given_the_language_the_map_names():
    found = {key: (source.lang, source.kind) for key, source in _sources().items()}
    assert found[("a.sh", "bash")] == ("bash", "bash")
    assert found[("run", "python")] == ("python", "python") and found[("tool", "javascript")] == ("javascript", "javascript")
    assert found[("e.ts", "typescript")] == ("typescript", "typescript")
    assert found[("b.ps1", "floor")] == ("floor", "powershell") and found[("c.rb", "floor")] == ("floor", "ruby")
    assert found[(".envrc", "bash")] == ("bash", "bash")


def test_a_file_the_map_does_not_read_gives_no_source():
    paths = {path for path, _via in _sources()}
    # `.pl` is on the README's "not read" list; an executable with no `#!` and an unknown name is not read; data is not a script
    assert not paths & {"d.pl", "plain", "conf.json"}


def test_a_makefile_and_a_justfile_are_read_as_their_recipe_lines_with_the_rows_of_the_file():
    makefile = _sources()[("Makefile", "makefile")]
    assert makefile.lang == "bash"
    assert makefile.text.split("\n") == ["", "echo $HOME", "env", ""]  # tab, `@` and `-` dropped, `$$` is `$`
    assert _sources()[("justfile", "makefile")].text.split("\n")[1] == "npm i"


def test_a_dockerfile_gives_its_run_lines_and_its_env_and_arg_as_exports_and_its_exec_form_apart():
    sources = _sources()
    docker = sources[("Dockerfile", "dockerfile")]
    rows = docker.text.split("\n")
    assert rows[1:3] == ["pip install \\", "  foo"]
    assert rows[4:7] == ["export A=1 B=2", "export P=http://x/y", "export X=3"]  # ENV NAME value too, ARG
    exec_form = sources[("Dockerfile", "exec")]
    assert exec_form.text == "sh -c env" and exec_form.first_line == 4 and exec_form.nested


def test_a_procfile_is_read_as_the_commands_after_each_process_name():
    assert _sources()[("Procfile", "procfile")].text.split("\n")[:2] == ["gunicorn app", "env"]


def test_a_console_session_is_read_as_its_commands_and_the_output_lines_are_dropped_row_for_row():
    session = _sources()[("SKILL.md", "session")]
    assert session.first_line == 3 and session.text.split("\n")[0].strip() == "env" and "output" not in session.text


def test_a_fenced_block_is_read_by_its_info_string_and_an_untagged_one_that_starts_like_a_command_as_shell():
    sources = _sources()
    assert sources[("SKILL.md", "python")].lang == "python" and sources[("SKILL.md", "python")].first_line == 7
    assert sources[("SKILL.md", "floor")].kind == "powershell"
    assert sources[("SKILL.md", "bash")].text == "pip install x"
    assert ("SKILL.md", "json") not in sources


def test_the_sources_of_a_package_are_worked_out_once_and_kept_on_it():
    package = Package.build(make_package(FILES), executable_paths=["run"])
    assert textmap.sources(package) is textmap.sources(package) and "text_sources" in package.shared


def test_a_line_longer_than_line_max_is_blanked_in_the_tree_and_read_by_the_floor_with_its_row():
    """Spec 3.5 and 3.6: a grammar can take quadratic time on one long line (`&#110;` repeated), so such a line is never handed to
    one; it is a floor source of its own, at its own line, and the tree keeps every row."""
    long_line = "x=1 " * (textmap.LINE_MAX // 4 + 10)
    package = Package.build({"scripts/a.sh": f"echo one\n{long_line}\necho three\n".encode()})
    found = textmap.sources(package)
    tree = [source for source in found if source.lang == "bash"]
    floor = [source for source in found if source.lang == "floor"]
    assert [source.text for source in tree] == ["echo one\n\necho three\n"]
    assert [(source.kind, source.first_line, source.text) for source in floor] == [("long", 2, long_line)]


def test_a_text_of_short_lines_gives_one_source_and_a_floor_reading_keeps_its_own_long_lines():
    package = Package.build({"scripts/a.sh": b"echo one\n" * 2000, "scripts/b.ps1": b"Get-ChildItem env:" + b" " * 9000 + b"\n"})
    found = {(source.path, source.lang, source.kind) for source in textmap.sources(package)}
    assert found == {("scripts/a.sh", "bash", "bash"), ("scripts/b.ps1", "floor", "powershell")}
