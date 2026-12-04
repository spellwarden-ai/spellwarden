"""Shell words as the scanner reads them (moved from `rules/config.py` in engine 1.31.0, unchanged, so that the guard's
recogniser, `spellwarden_scan.guardline`, splits a shell line exactly as the configuration rules do; security flag 1). Pure
(tests/test_pure.py)."""
from __future__ import annotations

SEPARATOR = None  # a command separator in a token stream


def sh_tokens(text: str, *, operators: bool) -> list[str | None]:
    """POSIX shell words of `text`: single quotes literal, double quotes with `\\` escapes of `"`, `\\`, `$` and a
    backquote, a backslash escaping the next character; with `operators`, unquoted `;`, `&`, `|`, `(`, `)` and newline
    end a command (`SEPARATOR`) and an unquoted `#` at a word's start comments to the end of the line. An unclosed
    quote runs to the end of the text. No expansion is performed. Linear in `text`."""
    tokens: list[str | None] = []
    word: list[str] = []
    started = False
    index, size = 0, len(text)
    while index < size:
        char = text[index]
        if char == "'":
            end = text.find("'", index + 1)
            end = size if end < 0 else end
            word.append(text[index + 1:end])
            started, index = True, end + 1
        elif char == '"':
            started, index = True, index + 1
            while index < size and text[index] != '"':
                if text[index] == "\\" and index + 1 < size and text[index + 1] in '"\\$`\n':
                    if text[index + 1] != "\n":
                        word.append(text[index + 1])
                    index += 2
                    continue
                word.append(text[index])
                index += 1
            index += 1
        elif char == "\\":
            if index + 1 < size and text[index + 1] != "\n":
                word.append(text[index + 1])
                started = True
            index += 2
        elif char in " \t\r\n" or (operators and char in ";&|()"):
            if started:
                tokens.append("".join(word))
            word, started = [], False
            if operators and char not in " \t\r":
                tokens.append(SEPARATOR)
            index += 1
        elif operators and char == "#" and not started:
            end = text.find("\n", index)
            index = size if end < 0 else end
        else:
            word.append(char)
            started, index = True, index + 1
    if started:
        tokens.append("".join(word))
    return tokens


def cmd_tokens(text: str) -> list[str | None]:
    """`cmd.exe` words of `text`: `"` toggles quoting and is removed, `^` escapes the next character outside quotes,
    unquoted whitespace ends a word, unquoted `&`, `|`, `(`, `)` and newline end a command. Linear in `text`."""
    tokens: list[str | None] = []
    word: list[str] = []
    started = quoted = False
    index, size = 0, len(text)
    while index < size:
        char = text[index]
        if char == '"':
            quoted, started = not quoted, True
        elif quoted:
            word.append(char)
        elif char == "^" and index + 1 < size:
            index += 1
            word.append(text[index])
            started = True
        elif char in " \t\r\n&|()":
            if started:
                tokens.append("".join(word))
            word, started = [], False
            if char in "\n&|()":
                tokens.append(SEPARATOR)
        else:
            word.append(char)
            started = True
        index += 1
    if started:
        tokens.append("".join(word))
    return tokens
