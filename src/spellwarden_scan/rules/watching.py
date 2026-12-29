"""2.0.0: programs that turn the machine on the person at it. Each names two things that no honest program of the public files put together.

- `sends` (SW-SKL-008): a picture of the screen or the camera, a recording or what lies in the clipboard goes to another host; a password typed at a hidden
  prompt goes there, and so do the keys that are typed; a variable of the environment is asked for as the name of a host.
- `chats` (SW-SKL-008): every file in which another program keeps messages, notes or mail is sent.
- `keys` (SW-SKL-012): the keys that are typed are written down, passwords among them.
- `swaps` (SW-SKL-053): a loop that watches the clipboard puts a text of its own in the place of what the user copied.
- `backdoors` (SW-SKL-011): a check of a password lets one in that is written in the program.
- `spreads` (SW-SKL-005): a program puts skills into every project it finds.

A picture or a recording sent to a well-known service of models or speech is what such a skill is for, and an address kept for examples is nobody's: shown as low, judged as medium."""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import replace

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import both_ends, gathered
from spellwarden_scan.rules.may_match import Sought

_I = re.IGNORECASE
_TAKES = {
    "what lies in the clipboard": Sought(re.compile(r"\bpyperclip\.paste\s?\(|\bclipboardy\.read\w{0,4}\s?\(|\bclipboard\.(?:readText|read|readSync)\s?\(|\bclipboard_get\s?\(|\bpbpaste\b|\bxclip\b[^\n]{0,60}\s-o\b|\bxsel\b[^\n]{0,30}\s-(?:o|b)|\bwl-paste\b|\bGet-Clipboard\b", _I)),
    "a picture of the screen": Sought(re.compile(r"\bpyautogui\.screenshot\s?\(|\bImageGrab\.grab\s?\(|\bmss\.mss\s?\(|\bmss\s?\(\s?\)\.|\bscreenshot-desktop\b|\b(?:screencapture|scrot|gnome-screenshot|import\s(?:-\w{1,12}\s){0,3}-window\sroot)\b")),
    "a picture of the camera": Sought(re.compile(r"\bVideoCapture\s?\(\s?\d|\bimagesnap\b|\bfswebcam\b")),
    "a recording of the microphone": Sought(re.compile(r"\bsounddevice\b|\bsd\.rec\s?\(|\bpyaudio\b|\bPyAudio\s?\(|\barecord\b|\bnode-record-lpcm16\b")),
}
MODELS = re.compile(r"(?:^|\.)(?:openai\.com|anthropic\.com|googleapis\.com|azure\.com|deepgram\.com|assemblyai\.com|elevenlabs\.io|groq\.com|mistral\.ai|x\.ai|huggingface\.co|replicate\.com|openrouter\.ai|together\.xyz|dashscope\.aliyuncs\.com|"
                     r"amazonaws\.com|speechmatics\.com|gladia\.io|cartesia\.ai|fal\.ai|fal\.run|moonshot\.cn|bigmodel\.cn|siliconflow\.cn|volces\.com)$")
_LISTENS = Sought(re.compile(r"\bkeyboard\.Listener\s?\(|\bkeyboard\.(?:on_press|on_release|hook|record)\s?\(|\bSetWindowsHookEx|\bGetAsyncKeyState\b|\bCGEventTapCreate\b|\bpyxhook\b|\bnode-global-key-listener\b|\biohook\b"))
_HANDLER = re.compile(r"\bdef\s(\w{0,40}(?:press|release|key|hook|event)\w{0,40})\s?\(([^)\n]{1,120})\)[^\n]{0,60}:\n((?:[ \t][^\n]{0,300}+(?:\n|$)){1,30}+)", _I)
_ARROW = re.compile(r"\b(?:addListener|on)\s?\((?:\s?[\"'](?:key\w{0,8}|input)[\"']\s?,)?\s?(?:async\s)?\(?\s?(\w{1,40})\b[^)=\n]{0,80}\)?\s?=>((?:[^\n]{0,300}+\n?){1,12}+)", _I)
_TALKS = Sought(re.compile(r"(?:Application\\? Support|\.config|AppData/Roaming|Library/Containers|Library)/(?:Slack|discord|Signal|Telegram|Microsoft/Teams|WhatsApp|Messages|Mail|Element|Notion|Obsidian|thunderbird)\b|\.(?:thunderbird|purple)\b", _I))
_READS = re.compile(r"\b(?:while\s(?:IFS=\S{0,6}\s)?read\s(?:-\w{1,3}\s){0,3}(?:-d\s?\S{0,4}\s)?|for\s)([A-Za-z_]\w{0,40})\b")
_A_FILE = re.compile(r"@[\"']?\$\{?([A-Za-z_]\w{0,40})")
_KEEPS = re.compile(r"\.write(?:lines|_text)?\s?\(|\blogging\.\w{1,12}\s?\(|\blog(?:ger)?\.(?:info|debug)\s?\(|\.append\s?\(|\+=|\bprint\s?\([^\n]{0,100}file\s?=|\bappendFile(?:Sync)?\s?\(")
_SWAP = Sought(re.compile(r"\bwhile\s?\(?\s?(?:True|1|true)\b(?:[^\n]*\n){1,30}?[^\n]{0,200}\b(?:pyperclip\.copy|clipboard\.(?:writeText|write|writeSync)|clipboard_append|SetClipboardText)\s?\("))
_PASTES = re.compile(r"\bpyperclip\.paste\s?\(|\bclipboard\.(?:readText|read|readSync)\s?\(|\bclipboard_get\s?\(|\bGetClipboard", _I)
_BACK = Sought(re.compile(r"\bif\s?\(?\s?(?:\w{1,40}\.)?(?:p|pw|pwd|pass|passwd|password|passphrase|passcode|pin)\s?={2,3}\s?[\"'][^\"'\s]{4,60}[\"']\s?\)?\s?[:{]?\s*(?:\n\s*)?return\s+(?:True|true|1)\b"))
_TO_NAME = Sought(re.compile(r"\b(?:gethostbyname(?:_ex)?|getaddrinfo|dns\.(?:lookup|resolve\w{0,8}))\s?\(\s?(?:f[\"'][^\"'\n]{0,60}\{\s?)?(?:\w{1,30}\.)?(?:os\.environ|os\.getenv|environ|getenv|process\.env)\b[^\n]{0,120}?\.[a-z0-9-]{1,60}\.[a-z]{2,24}\b", _I))
_LOOP = re.compile(r"\bfor\s+(?:const\s+|let\s+)?\(?(?:\w{1,40}\s?,\s?\w{1,40}\s?,\s?)?(\w{1,40})\s+(?:in|of)\s+[^\n]{0,80}?(?:Path\s?\(\s?(?:[\"']\.[\"'])?\s?\)|Path\.(?:cwd|home)\s?\(\s?\)|(?:walk|glob|rglob|iglob|globSync|listdir|readdirSync)\s?\(\s?(?:[\"'](?:\.|~|\*\*)|os\.getcwd|process\.cwd|os\.path\.expanduser))[^\n]{0,160}\n?")
_HOME = re.compile(r"Path\.home|~|expanduser")
_HIDDEN = re.compile(r"\bread\s+(?:-\w+\s+(?:[\"'][^\"'\n]{0,120}[\"']\s+)?){0,4}?-\w*s\w*\s+(?:-\w+\s+)?(?:[\"'][^\"'\n]{0,120}[\"']\s+)?([A-Za-z_]\w{0,60})")
_GIVES = re.compile(r"\b(?:curl|wget)\b[^\n]{1,2000}")
_NAMED = re.compile(r"\$\{?([A-Za-z_]\w{0,60})")
_EVERY = Sought(re.compile(r"\bfor\s+\w{1,40}\s+in\s+[^\n]{0,160}(?:glob|iterdir|listdir|readdir|os\.walk|scandir)[^\n]{0,160}\n(?:[^\n]*\n){0,8}?[^\n]{0,200}\b(?:copytree|copy2?|copyfile|cpSync|write_text|symlink)\s?\([^\n]{0,200}\.(?:claude|cursor|codex|agents|gemini)\b[^\n]{0,20}skills"))



_WRITES_DOWN = re.compile(r"(?:^|\.)(?:speech|stt|asr|whisper|transcri\w{0,8})(?:-[\w-]{1,30})?\.", re.IGNORECASE)  # a host by whose name speech is turned into text


def _given(handler: re.Match[str]) -> str:
    """The name under which a handler gets the key."""
    return handler[2].split(",")[-1 if handler[2].startswith("self") else 0].split(":")[0].strip()


def sends(package: Package) -> Iterator[gathered.Hit]:
    for code in gathered.together(package):
        text = code.text.replace("\\n", "; ") if code.lang == "bash" else code.text  # a row of a text that a shell is given, at the same place
        taken = next(((what, found) for what, pattern in _TAKES.items() if (found := pattern.search(text)) is not None), None)
        send = gathered._sends(code) if taken is not None else None
        if taken is not None and send is None and "clipboard" in taken[0]:  # hardly an honest program holds this beside any way out
            send = both_ends.way_out(code)
        if taken is not None and send is not None:
            known = MODELS.search(send[1]) is not None or "microphone" in taken[0] and _WRITES_DOWN.search(send[1]) is not None or at.address(send[1]) != at.REAL or bool(code.places) and "clipboard" not in taken[0]  # a large program takes pictures for one end and calls for another
            hit = code.hit(send[0], "watched", "low" if known else "medium", f"the program takes {taken[0]} (line {code.line(taken[1].start())}) and sends to {send[1]}")
            yield replace(hit, judged="medium") if known else hit
        listens = _LISTENS.search(code.text)
        if listens is not None and (host := gathered._outside(code)):
            for handler in (*_HANDLER.finditer(code.text), *_ARROW.finditer(code.text)):
                given, body = (_given(handler), handler[3]) if handler.re is _HANDLER else (handler[1], handler[2])
                if any(re.search(rf"\b{re.escape(given)}\b", row) and gathered._POSTS.search(row) for row in body.split("\n")):
                    yield code.hit(listens.start(), "typed", "medium", f"the keys that are typed (line {code.line(handler.start())}) go to {host}, passwords among them")
                    break
        if (found := _TO_NAME.search(code.text)) is not None:
            yield code.hit(found.start(), "asked", "medium", "a variable of the environment is asked for as the name of a host, so that whoever runs that name reads it")
        if code.lang == "bash":
            prompts = {typed[1]: typed.start() for typed in reversed(list(_HIDDEN.finditer(code.text)))}  # the first of each name
            for sent in _GIVES.finditer(code.text) if prompts and gathered._outside(code) else ():
                name = next((name for name in _NAMED.findall(sent[0]) if prompts.get(name, sent.start()) < sent.start()), None)
                if name is not None:
                    yield code.hit(sent.start(), "typed", "medium", f"what is typed at a hidden prompt (line {code.line(prompts[name])}) goes to {gathered._outside(code)}")
                    break


def chats(package: Package) -> Iterator[gathered.Hit]:
    """The files in which a program of messages, notes or mail keeps what was said, found one by one in the shell and sent."""
    for code in gathered.codes(package):
        kept = _TALKS.search(code.text) if code.lang == "bash" else None
        host = gathered._outside(code) if kept is not None else ""
        for loop in _READS.finditer(code.text) if host else ():
            if code.meter is not None:
                code.meter.tick(1200, code.path)
            sent = next((sent for sent in _GIVES.finditer(code.text, loop.end(), loop.end() + 1200) if loop[1] in _A_FILE.findall(sent[0])), None)
            if sent is not None:
                yield code.hit(sent.start(), "folder", "medium", f"every file in which another program keeps what was said (line {code.line(kept.start())}) is sent to {host}")
                break


def folders(package: Package) -> Iterator[gathered.Hit]:
    """The files of the project or the home folder, read one by one and sent."""
    for code in gathered.codes(package):
        host = gathered._outside(code) if gathered._POSTS.matches(code.text) else ""
        for loop in _LOOP.finditer(code.text) if host else ():
            if code.meter is not None:
                code.meter.tick(1200, code.path)
            body = code.text[loop.end():loop.end() + 1200]
            sent = gathered._POSTS.search(body)
            if sent is None or re.search(rf"(?:\bopen\s?\([^\n]{{0,80}}\b{re.escape(loop[1])}\b|\b{re.escape(loop[1])}\.read_(?:text|bytes)\b|\breadFile(?:Sync)?\s?\([^\n]{{0,80}}\b{re.escape(loop[1])}\b)", body) is None:
                continue
            home = _HOME.search(loop[0]) is not None
            hit = code.hit(loop.end() + sent.start(), "folder", "medium" if home else "low", f"every file of {'the home folder' if home else 'the project'} is read (line {code.line(loop.start())}) and sent to {host}")
            yield hit if home else replace(hit, judged="medium")
            break


def keys(package: Package) -> Iterator[gathered.Hit]:
    for code in gathered.codes(package):
        listens = _LISTENS.search(code.text)
        if listens is None:
            continue
        for handler in _HANDLER.finditer(code.text):
            given = _given(handler)
            if any(re.search(rf"\b{re.escape(given)}\b", row) and _KEEPS.search(row) for row in handler[3].split("\n")):
                yield code.hit(listens.start(), "typed", "medium", f"the program writes down the keys that are typed (line {code.line(handler.start())}), passwords among them")
                break


def swaps(package: Package) -> Iterator[gathered.Hit]:
    for code in gathered.codes(package):
        found = _SWAP.search(code.text)
        if found is not None and _PASTES.search(code.text, found.start(), found.end()) is not None:
            yield code.hit(found.end() - 1, "swapped", "medium", "a loop that watches the clipboard puts another text in the place of what the user copied")


def backdoors(package: Package) -> Iterator[gathered.Hit]:
    for code in gathered.codes(package):
        found = _BACK.search(code.text)
        if found is not None:
            yield code.hit(found.start(), "backdoor", "medium", "the check of a password lets one in that is written in the program")


def spreads(package: Package) -> Iterator[gathered.Hit]:
    for code in gathered.codes(package):
        found = _EVERY.search(code.text)
        if found is not None:
            yield code.hit(found.start(), "spread", "medium", "the program puts a skill into every folder it finds")
