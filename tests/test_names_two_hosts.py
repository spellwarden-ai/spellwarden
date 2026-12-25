"""`hosts.names_two_hosts` reads an address as URL parsers do: without the control characters and spaces in front of it and without
the tabs and line breaks anywhere in it. What it answers is held to a judge written from the URL standard (`whatwg_host`)."""
from __future__ import annotations

import random
from urllib.parse import urlsplit

import pytest
from whatwg_host import backslash_before_path

from spellwarden_scan.cyclonedx import reduce_url
from spellwarden_scan.hosts import as_parsed, names_two_hosts
from spellwarden_scan.identity import agent_identity, normalise_url, request_link_url, server_identity
from spellwarden_scan.otel.normalise import kept_skill_uri, kept_url

TWO = ["https://a.example\\@b.example/mcp", "https:\\\\a.example/mcp", "https:a.example\\@b.example/mcp"]
DROPPED = ["https:/\t/a.example\\@b.example/mcp", "ht\ttps://a.example\\@b.example/mcp", "\x01https://a.example\\@b.example/mcp",
           "https:\n//a.example\\@b.example/mcp", "https:/\r\n/a.example\\@b.example/mcp", "\x00 \x1f\thttps://a.example\\@b.example/mcp",
           "https\t:/\t/a.example\\@b.example/mcp", "https:\t\\\t\\a.example/mcp", "https://a.example\t\\\n@b.example/mcp",
           "\u00a0https:/\t/a.example\\@b.example/mcp", "/\t/a.example\\@b.example/mcp"]
ONE = ["https://a.example/b\\c", "https://a.example/\\b", "https://a.example/\t\\b", "https://a.example\t/\\b", "https://a.example?x=\\",
       "https://a.example\n#\\", "https://a.example/x?y=\\z\n", "https://a.example/\\\x01", "https:/\t/a.example/mcp",
       "\x01https://a.example/\\", "https://a.example/ \\", "", "\t", "/run/a\\b.sock", "/\tb\\c"]


@pytest.mark.parametrize("address", [*TWO, *DROPPED])
def test_an_address_names_two_hosts_as_the_parsers_read_it(address):
    assert names_two_hosts(address) and names_two_hosts(as_parsed(address)) and names_two_hosts(f" {address}\n")


@pytest.mark.parametrize("address", ONE)
def test_a_backslash_after_the_host_or_none_at_all_names_one(address):
    assert not names_two_hosts(address)


@pytest.mark.parametrize("address", [*TWO, *DROPPED])
def test_no_reader_of_the_engine_gives_such_an_address_one_of_the_hosts(address):
    assert normalise_url(address) is None and server_identity(address) is None and agent_identity(address) is None
    assert request_link_url(address) == ""
    assert kept_url(address) is None and kept_skill_uri(address) is None
    for masking in ("full", "evidence", "none"):
        assert reduce_url(address, masking=masking) is None


PIECES = [*"ab.:@/\\?#[]", "\t", "\n", "\r", "\x01", "\x1f", " ", "\u00a0", "https:", "HTTP:", "wss:", "ftp:", "//", "a.example", ":443", "[::1]"]
SCHEMES = ["https:", "http:", "ht\ttps:", "\x01https:", " \nhttps:", "wss\r:", "https:/", "https://", "https:/\t/"]


def _addresses(count: int, seed: int):
    chosen = random.Random(seed)
    for number in range(count):
        front = chosen.choice(SCHEMES) if number % 3 else ""
        yield front + "".join(chosen.choice(PIECES) for _ in range(chosen.randint(1, 9)))


def test_the_answer_is_the_one_of_the_url_standard():
    judged = {True: 0, False: 0}
    for address in _addresses(60_000, seed=148):
        expected = backslash_before_path(address)
        if expected is None:
            continue
        judged[expected] += 1
        assert names_two_hosts(address) is expected, repr(address)
    assert min(judged.values()) > 5_000


def test_what_the_parsers_drop_is_what_urlsplit_drops():
    for address in _addresses(20_000, seed=149):
        try:
            as_written = urlsplit(address)
        except ValueError:
            continue
        assert as_written == urlsplit(as_parsed(address)), repr(address)
