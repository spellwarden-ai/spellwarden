"""Engine 1.40.0: the masking gaps. A credential in a path segment that holds a line feed once decoded, `Bearer` and `Basic`
tokens behind a percent escape or a `+`, a token that holds percent escapes, and a secret-like name followed by closing characters
before its sign are masked as the plain forms always were. Masking stays idempotent and linear in time, and what stays unmasked
is named here, so a later change to one of those is a decision and not an accident. Every secret below is a made-up short word."""
from __future__ import annotations

import os
import re
import time

import pytest

from spellwarden_scan import cyclonedx as cdx
from spellwarden_scan import evidence
from spellwarden_scan.evidence import mask_credentials, mask_name
from spellwarden_scan.rules import patterns as P

SECRET = "Zq7Wv3Kp"
SPEED_FACTOR = float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))
HOST = "https://mcp.example.com"


# --- M1, M2: a line feed in the decoded segment ------------------------------------------------------------------------------

@pytest.mark.parametrize("segment, masked", [
    ("key=ab%0Acd", "key=***"),            # M1: the line feed inside the value
    ("key=%0A", "key=***"),                # M2: the line feed as the whole value
    ("key=ab%0A", "key=***"),              # at the end: masked on 1.39.0 already, and still
    ("API-KEY=a%0D%0Ab", "API-KEY=***"),
    ("x_token=%E2%80%A8z", "x_token=***"),
    ("key=", "key="),                      # no value: nothing to mask, as before
    ("monkey=ab%0Acd", "monkey=ab%0Acd"),  # not a name of the expression
])
def test_a_credential_segment_with_a_line_feed_in_its_value_is_masked_whole(segment, masked):
    assert cdx.reduce_url(f"{HOST}/{segment}/mcp") == f"{HOST}/{masked}/mcp"


def test_the_path_credential_expression_crosses_a_line_break_and_stays_the_backends_text():
    assert cdx._PATH_CREDENTIAL.flags & re.DOTALL and cdx._PATH_CREDENTIAL.flags & re.IGNORECASE
    assert cdx._PATH_CREDENTIAL.pattern == (
        r"^((?:[A-Za-z0-9]+[_-])*(?:key|apikey|token|secret|password|passwd|sig|signature))=.+$")


# --- M3 to M5: the scheme word and its token -------------------------------------------------------------------------------------

@pytest.mark.parametrize("text, masked", [
    (f"Bearer%20{SECRET}", "Bearer%20***"),                       # M3
    (f"Basic%20{SECRET}", "Basic%20***"),
    (f"Bearer+{SECRET}", "Bearer+***"),                           # M4
    (f"basic+{SECRET}", "basic+***"),
    (f"Bearer%09{SECRET}", "Bearer%09***"),                       # M4a: another escape is the separator
    (f"Bearer%0A{SECRET}", "Bearer%0A***"),
    (f"Bearer%2B{SECRET}", "Bearer%2B***"),
    (f"Bearer%2520{SECRET}", "Bearer%25***"),                     # the `%20` encoded again: `%25` is the separator
    ("Bearer abc%2Fdef", "Bearer ***"),                           # M5: the token holds percent escapes
    ("Basic dXNlcjpw%3D%3D", "Basic ***"),
    ("Basic+%2Babc", "Basic+***"),                                # one separator: a token that starts with an encoded `+`
    ("Bearer%20%2Fabc", "Bearer%20***"),
    (f"Bearer%20%20{SECRET}", "Bearer%20***"),                    # one separator and no more
    (f"Bearer++{SECRET}", "Bearer+***"),
    (f"Bearer  {SECRET}", "Bearer ***"),                          # white space, as before: one space
    (f"Bearer\t{SECRET}", "Bearer ***"),
])
def test_a_scheme_word_followed_by_one_separator_masks_the_whole_token(text, masked):
    assert mask_credentials(text) == masked
    assert mask_credentials(masked) == masked
    assert SECRET not in mask_credentials(text) and "abc" not in mask_credentials(text) and "dXNl" not in mask_credentials(text)


@pytest.mark.parametrize("text, masked", [
    (f"basic+password: {SECRET}", "basic+***: ***"),              # the name the assigned-value pass masks by
    (f"Basic+--token {SECRET}", "Basic+*** ***"),                 # the option the command pass masks by
    (f"Bearer abc%20password: {SECRET}", "Bearer ***: ***"),
    (f"bearer%2BDB_PASS:{SECRET}", "bearer%2B***:***"),
    (f"{{token}} = api_key' = =){SECRET}", "{token} = ***' = ***"),
    (f"Bearer+{SECRET * 4}", "Bearer+***"),                       # a long token: the mixed-run mask, then the scheme's
    (f"Bearer%20{SECRET * 4}", "Bearer%20***"),
])
def test_the_new_masks_never_hide_the_name_or_the_option_another_mask_needs(text, masked):
    """1.39.0 hid the secret of the first five by a name or an option that a wider expression, run first, would have taken away. The
    new expressions run after every pass it had, so nothing it hid is shown."""
    assert mask_credentials(text) == masked
    assert mask_credentials(masked) == masked and SECRET not in masked


def test_a_header_and_a_name_are_masked_as_before():
    assert mask_credentials(f"Authorization: Bearer%20{SECRET}") == "Authorization: ***"
    assert mask_credentials(f"Authorization: Bearer+{SECRET}") == "Authorization: ***"
    assert mask_credentials(f"Authorization: Bearer {SECRET}") == "Authorization: Bearer ***"
    assert mask_name("basic+auth") == "basic+auth" and mask_name("bearer token") == "bearer token"
    for name in ("[token]=x", "{token}=x", "docs/(token)=x.md"):  # a file name is words: closing characters add no reading to it
        assert mask_name(name) == name


# --- M6: closing characters between a name and its sign -----------------------------------------------------------------------------

M6 = [
    ("{token}=", "{token}=***"), ("[token]=", "[token]=***"), ("${TOKEN}=", "${TOKEN}=***"), ("<token>: ", "<token>: ***"),
    ("{{token}}=", "{{token}}=***"), ("(token)=", "(token)=***"), ("params[token]=", "params[token]=***"),
    ("user[password]=", "user[password]=***"), ('config["password"] = ', 'config["password"] = ***'),
    ("os.environ['API_KEY'] = ", "os.environ['API_KEY'] = ***"), ("{authorization}=", "{authorization}=***"),
    ("(cookie)=", "(cookie)=***"), ("[DB_PASS]=", "[DB_PASS]=***"), ("token = ", "token = ***"),
]


@pytest.mark.parametrize("prefix, masked", M6)
def test_a_value_after_a_name_and_closing_characters_is_masked_as_after_the_bare_name(prefix, masked):
    for value, shown in ((SECRET, "***"), (f'"{SECRET}"', '"***"'), (f"'{SECRET}'", "'***'")):
        text = f"{prefix}{value}"
        once = mask_credentials(text)
        assert once == masked[:-3] + shown, text
        assert mask_credentials(once) == once


def test_a_placeholder_value_after_closing_characters_stays_readable_as_after_the_bare_name():
    for text in ("{token}=$TOKEN", "[token]=<your-key>", "params[token]=${TOKEN}", "(password)=changeme", "{token}=xxxx"):
        assert mask_credentials(text) == text, text
    assert mask_credentials("token=$TOKEN") == "token=$TOKEN"


def test_assigned_secret_which_detects_sw_skl_011_is_not_touched():
    assert P.ASSIGNED_SECRET.pattern == r"""(password|passwd|secret|api[_-]?key|token)\s*[:=]\s*["']([^"'\s]{8,})["']"""


# --- what stays unmasked, named (the README's Limits section says so) ---------------------------------------------------------------

STAYS_UNMASKED = (
    f"Bearer:{SECRET}",                  # a scheme word followed by `:` or `=`
    f"Bearer={SECRET}",
    f"Bearer&nbsp;{SECRET}",             # an HTML escape
    f"Bearer\\u0020{SECRET}",            # a JSON escape
    f'Bearer "{SECRET}"',                # a quoted token
    f"token%3D{SECRET}",                 # a percent-encoded sign after a name
)


@pytest.mark.parametrize("text", STAYS_UNMASKED)
def test_the_named_spellings_stay_unmasked(text):
    assert mask_credentials(text) == text


def test_a_line_break_before_the_name_or_the_sign_in_a_path_segment_stays_unmasked():
    for segment in (f"x%0Akey={SECRET}", f"key%0A={SECRET}"):
        assert cdx.reduce_url(f"{HOST}/{segment}/mcp") == f"{HOST}/{segment}/mcp"


def test_a_long_value_in_a_named_spelling_is_cut_as_before():
    long = SECRET * 3
    for text in STAYS_UNMASKED:
        shown = mask_credentials(text.replace(SECRET, long))
        assert "***" in shown and long not in shown, text
    for segment in (f"x%0Akey={long}", f"key%0A={long}"):
        assert long not in cdx.reduce_url(f"{HOST}/{segment}/mcp")


# --- linear time and idempotence ------------------------------------------------------------------------------------------------------

N = 300_000
REPEATED = ["Bearer%20", "bearer+", "Basic ", "Bearer%2", "bearer%20%", "Basic+%", "basic+***", "token]", "token}", "{token", "pass)", "password>",
            'password"', "[authorization]", "cookie)", "(token) ", "token]]]]]]]]]", "password}}}}}}}}}}}}"]
EXPRESSIONS = ([(evidence._SCHEME_ESCAPED, token) for token in REPEATED[:7]]
               + [(P.ASSIGNED_VALUE_CLOSED, token) for token in REPEATED[7:]])


def _line(token: str) -> str:
    return (token * (N // len(token) + 1))[:N]


@pytest.mark.parametrize("expression, token", EXPRESSIONS, ids=[repr(token) for _, token in EXPRESSIONS])
def test_each_new_expression_reads_a_repeated_prefix_line_in_linear_time(expression, token):
    started = time.perf_counter()
    expression.search(_line(token))
    assert time.perf_counter() - started < 1.0 * SPEED_FACTOR


@pytest.mark.parametrize("token", REPEATED)
def test_masking_a_repeated_prefix_line_is_linear_and_idempotent(token):
    line = _line(token)[:60_000]
    started = time.perf_counter()
    once = mask_credentials(line)
    assert time.perf_counter() - started < 2.0 * SPEED_FACTOR
    assert mask_credentials(once) == once


@pytest.mark.parametrize(("text", "shown"), [
    ("cb?h=Authorization%3A%20Bearer%20hunter2", "cb?h=Authorization%3A%20Bearer%20***"),   # the scheme word behind another escape
    ("%22Bearer%20hunter2%22", "%22Bearer%20***"),
    ("x%20Basic+hunter2 y", "x%20Basic+*** y"),
    ("Bearer+http://u:p@h/x", "Bearer+http://u:***@h/x"),                                    # a URL is no token: masked as a URL
    ("docker login {token}=abc; ssh -p 2222 host", "docker login {token}=*** ssh -p *** host"),  # a swallowed separator
    ("curl params[token]=abc; tool -b other", "curl params[token]=*** tool -b ***"),
    ('https://x"Bearer+a/:hunter2@h\\1', 'https://x"Bearer+***:***@h\\1'),                     # the password behind a masked token
])
def test_the_added_passes_reach_an_encoded_header_and_one_pass_is_the_fixed_point(text, shown):
    assert mask_credentials(text) == shown
    assert mask_credentials(shown) == shown


def test_a_token_that_swallows_the_end_of_an_address_leaves_nothing_for_a_second_pass():
    for text in ("x:.Bearer+NafTx6XMuaa/@", "see x:.Bearer%20abc/@ and y"):
        masked = mask_credentials(text)
        assert mask_credentials(masked) == masked and "NafTx6" not in masked


def test_scheme_words_in_a_row_are_masked_in_one_pass():
    once = mask_credentials("Basic+Bearer++ftp://x.exampleagY78PV'")
    assert mask_credentials(once) == once
