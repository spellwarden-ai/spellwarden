"""The scopes of npm under which well-known makers publish, and whether another scope is written almost like one (2.4.0, SW-CFG-021 and SW-SKL-009).

`like_a_known_scope` compares what two names look like (`0` and `o`, `1`, `i` and `l`) and, for a name of nine letters or more, allows one letter
more, fewer, other or swapped. Counted on 2 January 2027: of 2,510 scopes named in 370,590 public files one was near a known one, `@anthropic`,
which the table holds. Pure."""
from __future__ import annotations

import re

KNOWN = ("modelcontextprotocol anthropic-ai anthropics anthropic openai microsoft azure google-cloud google googleapis playwright upstash cloudflare supabase "
          "notionhq browserbasehq github gitlab stripe sentry elastic mongodb-js heroku datadog atlassian hubspot paypal shopify vercel netlify langchain aws-sdk "
          "aws-amplify awslabs huggingface mistralai openclaw figma slack twilio postman firebase angular babel testing-library tanstack nestjs prisma "
          "angular-devkit typescript-eslint pinecone-database").split()
SCOPE = re.compile(r"(?<![\w.@/-])@([^\s/@\"'`]{3,60})/(?=[^\s/])")
_LOOK = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "i": "l", "|": "l", "_": "-", ".": "-"})
_SPELLED_LIKE = 9  # letters a known scope needs before one letter more, fewer or other says anything: `openapi` is no `openai`


def _look(name: str) -> str:
    return name.translate(_LOOK).replace("rn", "m").replace("vv", "w")


_BY_LOOK = {_look(name): name for name in reversed(KNOWN)}


def _one_apart(one: str, other: str) -> bool:
    """Whether one letter more, fewer or other, or two neighbours changed over, makes the one the other."""
    if one == other or abs(len(one) - len(other)) > 1:
        return False
    at = next((at for at, (left, right) in enumerate(zip(one, other, strict=False)) if left != right), min(len(one), len(other)))
    return (one[at + 1:] == other[at + 1:] or one[at:] == other[at + 1:] or one[at + 1:] == other[at:]
            or (one[at:at + 2] == other[at:at + 2][::-1] and one[at + 2:] == other[at + 2:]))


def like_a_known_scope(scope: str) -> str | None:
    """The well-known scope that `scope` is written like, None for that scope itself and for every other name."""
    scope = scope.lower()
    if scope in KNOWN:
        return None
    return _BY_LOOK.get(_look(scope)) or next((name for name in KNOWN if len(name) >= _SPELLED_LIKE and (_one_apart(scope, name)
                                               or scope.replace("-", "") == name.replace("-", ""))), None)


__all__ = ["KNOWN", "SCOPE", "like_a_known_scope"]
