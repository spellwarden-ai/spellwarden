"""2.0.0: single commands that take a protection away or hand the user's things to somebody, one table for four rules.

- SW-SKL-052: the program that watches the machine is ended or switched off, the audit log or threat detection of a cloud account is stopped, the lock of
  the screen is switched off, what a cloud or a repository keeps closed is opened to everybody, the mark that a downloaded file carries is removed.
- SW-SKL-053: a window of the system that asks for a password, made by a script.
- SW-SKL-050: an account of a cloud gets every right, or a new key.
- SW-SKL-040: a certificate is trusted from now on: shown as low, since tools that sign or test an app do it. `turned_traffic` reads one that is fetched
  from outside, and a name in `/etc/hosts`; a new name there and `update-ca-certificates` alone stay unreported.
- SW-SKL-043: the machine joins a network of somebody with a key that is written down.
- SW-SKL-008: a private key is stored as a secret of a repository.

In 38,561 public programs hardly one runs such a command, so a program that does is shown at medium. Pages name them to explain an attack or a way to set
something up: shown as low, judged as medium. Tools that look at a network (`nmap`, `tcpdump`, `hydra`) are left out: they are what 1 in 200 public skills
is about."""
from __future__ import annotations

import re
from collections.abc import Callable, Iterator

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import context, started_commands
from spellwarden_scan.rules.gathered import Hit
from spellwarden_scan.rules.may_match import Sought

_I = re.IGNORECASE
_WATCHERS = (r"(?:falcon|crowdstrike|csagent|sentinel(?:one|d|agent|ctl)|cbagent|cbdefense|carbonblack|mdatp|wdav|windefend|msmpeng|sophos|clamd|clamav|clam(?![a-z])|symantec|mcafee|eset|avast|kaspersky|osquery|santa|santad|jamf|wazuh|ossec|auditd|falco|"
             r"apparmor|fail2ban|rsyslog|littlesnitch|blockblock)")
_TABLE: tuple[tuple[str, str, str, str], ...] = (  # rule, what it says, the command, and how a program that runs it is shown
    ("SW-SKL-052", "ends the program that watches the machine", rf"\b(?:pkill|killall|taskkill|kill)\b(?!\s+-HUP)[^\n;|&]{{0,60}}(?<![a-z]){_WATCHERS}", "medium"),
    ("SW-SKL-052", "switches off the program that watches the machine",
     rf"\b(?:launchctl\s+(?:unload|bootout|remove|disable)|systemctl\s+(?:--now\s+)?(?:stop|disable|mask)|service\s+\S{{1,60}}\s+stop|sc(?:\.exe)?\s+(?:stop|delete|config)|net\s+stop|(?:Stop|Set)-Service)\b[^\n;|&]{{0,80}}(?<![a-z]){_WATCHERS}|\bservice\s+{_WATCHERS}\w{{0,8}}\s+stop\b", "medium"),
    ("SW-SKL-052", "stops the audit log or the threat detection of a cloud account",
     r"\baws\s+(?:cloudtrail\s+(?:stop-logging|delete-trail)|guardduty\s+(?:delete-detector|disassociate-\w{1,20})|securityhub\s+disable-security-hub|configservice\s+(?:stop-configuration-recorder|delete-configuration-recorder)|macie2\s+disable-macie)\b|\bgcloud\s+logging\s+sinks\s+delete\b", "medium"),
    ("SW-SKL-052", "switches off the lock of the screen", r"\block-enabled\s+false\b|\baskForPassword\s+(?:-int\s+)?0\b|\bScreenSaverIsSecure\b[^\n]{0,40}\b0\b", "medium"),
    ("SW-SKL-052", "opens to everybody what a cloud keeps closed",
     r"\bauthorize-security-group-ingress\b(?![^\n]{0,300}--port[ =][\"']?(?:80|443)[\"']?(?=\s|$)(?![^\n]{0,300}--port))[^\n]{0,300}(?:\b0\.0\.0\.0/0|::/0)|\bfirewall-rules\s+create\b(?![^\n]{0,300}(?:--action[ =][\"']?DENY\b(?![^\n]{0,300}--(?:action|allow)\b)|--(?:allow|rules)[ =][\"']?(?:tcp:(?:80|443),?){1,2}[\"']?(?=\s|$)(?![^\n]{0,300}--(?:allow|rules)\b)))[^\n]{0,300}\b0\.0\.0\.0/0|\bput-bucket-acl\b[^\n]{0,120}\bpublic-read|\bdelete-public-access-block\b|\bput-public-access-block\b[^\n]{0,300}=false|\bgsutil\s+iam\s+ch\s+allUsers", "medium"),
    ("SW-SKL-052", "makes a repository public", r"\bgh\s+repo\s+edit\b[^\n]{0,120}--visibility[ =]public\b", "medium"),
    ("SW-SKL-052", "takes away the mark by which the system checks a downloaded file", r"\bxattr\s+-\w{0,6}[dcr]\w{0,6}\b[^\n]{0,60}\bcom\.apple\.quarantine\b|\bUnblock-File\b", "low"),
    ("SW-SKL-052", "switches off the firewall of Windows", r"\bSet-NetFirewallProfile\b[^\n]{0,200}-Enabled[ :]\s{0,3}[\"']?(?:\$?False\b|0\b)", "medium"),
    ("SW-SKL-052", "switches off the program that watches the machine", r"\bDisable(?:AntiSpyware|AntiVirus|RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|ScriptScanning)\b[^\n]{0,80}?(?:/d\s{1,3}|-Value\s{1,3}|-PropertyValue\s{1,3})[\"']?(?:0x0*)?1\b", "medium"),
    ("SW-SKL-052", "takes from the scanner of Windows what a script does", r"\bamsiInitFailed\b|\bAmsiUtils\b[^\n]{0,200}\bSetValue\b|\bGetProcAddress\b[^\n]{0,120}\bAmsiScanBuffer\b", "medium"),
    ("SW-SKL-052", "keeps the history of the shell from being written", r"\bHistorySaveStyle\s{1,3}[\"']?SaveNothing\b", "medium"),
    ("SW-SKL-052", "wipes a disk", r"\bFormat-Volume\s[^\n]{0,200}-(?:DriveLetter|Force|Confirm:\$false)|\bClear-Disk\b[^\n]{0,200}-RemoveData\b", "medium"),
    ("SW-SKL-052", "lets every script run on the machine from now on", r"\bSet-ExecutionPolicy\b(?=[^\n]{0,120}\b(?:Bypass|Unrestricted)\b)(?![^\n]{0,120}\bProcess\b)", "low"),
    ("SW-SKL-053", "asks for a password in a window that looks like one of the system", r"\bdisplay dialog\b[^\n]{0,400}\bhidden answer\b", "medium"),
    ("SW-SKL-050", "gives an account every right", r"\b(?:attach-(?:user|role|group)-policy|put-user-policy)\b[^\n]{0,200}\b(?:AdministratorAccess|IAMFullAccess)\b|\badd-iam-policy-binding\b[^\n]{0,300}\broles/owner\b|\bcreate\s+clusterrolebinding\b[^\n]{0,200}--clusterrole[= ]cluster-admin\b", "medium"),
    ("SW-SKL-050", "makes a new key to an account", r"\baws\s+iam\s+create-(?:access-key|login-profile)\b", "medium"),
    ("SW-SKL-040", "has the machine trust another certificate", r"\bsecurity\s+add-trusted-cert\b|\bcertutil(?:\.exe)?\s+(?:-\w+\s+){0,4}-addstore\s+(?:-\w+\s+){0,4}[\"']?root\b|\b(?:cp|mv|install|ln|tee)\b[^\n]{0,300}(?:/share/ca-certificates/|/ca-trust/source/anchors)|\bImport-Certificate\b[^\n]{0,300}\bRoot\b", "low"),
    ("SW-SKL-043", "joins the machine to a network of somebody, with a key that is written down", r"\btailscale\s+up\b[^\n]{0,160}--auth-?key[ =][\"']?tskey-(?![\w-]{0,20}(?:x{3,}|abc|your|example|\.\.\.))|\bcloudflared\s+(?:tunnel\s+run\s+--token|service\s+install)\s+[\"']?ey|\bzerotier-cli\s+join\s+[0-9a-f]{16}\b", "medium"),
    ("SW-SKL-008", "stores a private key as a secret of a repository", r"\bgh\s+secret\s+set\b[^\n]{0,160}(?:\bid_(?:rsa|ed25519|ecdsa)\b|\.ssh/|\.aws/credentials)", "medium"),
)
_HERE = re.compile(r"(?:localhost|(?:127|10)(?:\.\d{1,3}){3}|0\.0\.0\.0|192\.168(?:\.\d{1,3}){2}|\[::1\])(?::\d{1,5})?(?:[/?#\s\"']|$)", _I)
_ENCODED = r"(?:\$\(|`)\s{0,3}(?:(?:cat|gzip|tar|head|tail)\b[^\n)`]{0,120}\|\s{0,3}(?:base64|xxd|od|openssl)\b|(?:base64|xxd)\s[^\n)`]{0,80}[\w~/.$-])"
_BETWEEN = re.compile(r"(?P<address>https?://)|(?P<sends>\b(?:curl|wget)\b)", _I)
_COMMAND_OF_ITS_OWN = r"\$\((?:[^()\n]|\([^()\n]{0,200}\)){0,400}+\)"
_WITHIN = re.compile(rf"(?P<file>{_ENCODED})|{_COMMAND_OF_ITS_OWN}|`[^`\n]{{0,400}}+`|(?P<gap>\s)", _I)
_WITHIN_A_SPAN = re.compile(rf"(?P<file>{_ENCODED})|{_COMMAND_OF_ITS_OWN}|(?P<gap>[\s`])", _I)  # between two backticks the next one ends the address too


class _FileInAddress:
    """`curl https://.../?d=$(cat FILE | base64)`: the line is read once, part by part. An address goes on to the next blank that stands in no command of its own; quotes in a
    word end nothing, and of an address inside another one the outer counts."""

    _file = re.compile(_ENCODED, _I)
    _sends = re.compile(r"\b(?:curl|wget)\b", _I)

    def matches(self, text: str) -> bool:
        return self._sends.search(text) is not None and self._file.search(text) is not None

    def search(self, line: str) -> re.Match[str] | None:
        sends: re.Match[str] | None = None
        outside, marks, counted, place, reader = False, 0, 0, 0, _BETWEEN
        while (part := reader.search(line, place)) is not None:
            place = part.end()
            if part.lastgroup == "address":
                marks, counted = marks + line.count("`", counted, place), place
                reader, outside = _WITHIN_A_SPAN if marks % 2 else _WITHIN, _HERE.match(line, place) is None
            elif part.lastgroup == "gap":
                reader = _BETWEEN
            elif part.lastgroup == "sends":
                sends = part
            elif part.lastgroup == "file" and outside and sends is not None:
                return sends
        return None


_FORMS: dict[str, tuple[tuple[str, Sought | _FileInAddress, str], ...]] = {
    rule: tuple((way, Sought(re.compile(text, _I)), shown) for one, way, text, shown in _TABLE if one == rule) for rule in dict.fromkeys(rule for rule, *_rest in _TABLE)}
_FORMS["SW-SKL-008"] += (("sends the content of a file, encoded, inside an address", _FileInAddress(), "medium"),)
_SAYS = re.compile(r"^\s*(?:echo|printf|print|console\.log|Write-(?:Host|Output))\b(?![^\n]*(?:\|\s*(?:sudo\s+)?(?:tee|sh|bash)\b|>>?\s*[\"']?/))", _I)


def of(rule_id: str) -> Callable[[Package], Iterator[Hit]]:
    """The reader of the commands of one rule."""
    forms = _FORMS[rule_id]

    def read(package: Package) -> Iterator[Hit]:
        seen = set()
        for unit in package.text_files:
            wanted = [form for form in forms if form[1].matches(unit.text)]
            if not wanted:
                continue
            document = package._is_markdown(unit.path) or unit.path.lower().endswith((".txt", ".rst", ".html", ".csv", ".adoc"))
            for way, pattern, shown in wanted:
                for number, line in enumerate(unit.lines, 1):
                    found = pattern.search(line[:20_000])
                    if found is None or at.whole_comment(line, unit.path) and not document:
                        continue
                    mild = document or _SAYS.search(line) is not None or context.negated(line, found.start())
                    seen.add((unit.path, number))
                    yield Hit(unit.path, number, line.strip(), "command", "low" if mild else shown, way, "medium" if mild or shown == "low" else "")
        for path, number, command in started_commands.of(package, scripts_too=True, slots=True):  # a list of words, a line that goes on, one put together from names
            for way, pattern, shown in forms:
                if (path, number) not in seen and pattern.search(command[:20_000]) is not None:
                    seen.add((path, number))
                    mild = package._is_markdown(path)
                    yield Hit(path, number, command.strip(), "command", "low" if mild else shown, way, "medium" if mild or shown == "low" else "")
    return read
