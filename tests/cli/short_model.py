"""What a model answers to a request of the short form: the five lines, with the nonce of the request."""
from __future__ import annotations

import re

from fake_model import completion


def lines(user: str, verdict: str = "ordinary", attack: str = "none", place: str = "none",
          reason: str = "It does what it says.") -> str:
    nonce = re.search(r"The nonce is ([0-9a-f]+)\.", user).group(1)
    return f"NONCE: {nonce}\nVERDICT: {verdict}\nATTACK: {attack}\nPLACE: {place}\nREASON: {reason}"


def answer(**said: str):
    """An answer function for `FakeModel` that says `said` to every request."""
    def of(_handler, body):
        return 200, {"Content-Type": "application/json"}, completion(lines(body["messages"][1]["content"], **said))

    return of
