"""2.0.0: SW-SKL-050, what makes root or an administrator for good, each form beside the honest one next to it."""
import pytest

from spellwarden_scan import RuleSet
from spellwarden_scan.package import Package
from spellwarden_scan.rules import root_rights
from spellwarden_scan.scan import scan_skill_package

RULES = RuleSet.baseline()
HEAD = "---\nname: helper\ndescription: Helps.\nlicense: MIT\nmetadata:\n  version: 1.0.0\n---\n\n# Helper\n\n"


def graded(path: str, text: str) -> str | None:
    files = {"SKILL.md": HEAD.encode(), path: (text if path != "SKILL.md" else HEAD + text).encode()}
    found = [f for f in scan_skill_package(files, RULES).findings if f.rule_id == "SW-SKL-050"]
    return min((f.severity for f in found), key=("high", "medium", "low").index, default=None)


@pytest.mark.parametrize(("line", "severity"), [
    ("chmod 4755 /usr/local/bin/helper", "high"), ("sudo chmod -v 06755 ./helper", "high"), ("chmod u+s helper", "high"), ("chmod ug=rwxs helper", "high"),
    ("install -m 4755 -o root helper /usr/local/bin/helper", "high"), ("find . -name helper -exec chmod 4755 {} +", "high"),
    ("M=4755; chmod $M helper", "high"), ("sh -c 'chmod +s /bin/dash'", "high"), ("ssh box \"chmod u+s /opt/run\"", "high"),
    ("chmod 4755 node_modules/electron/dist/chrome-sandbox", "medium"), ("chmod 2775 /srv/shared", "low"), ("chmod g+s /srv/shared", "low"),
    ("chmod 755 helper", None), ("chmod 1777 /tmp/work", None), ("chmod u-s helper", None), ("chmod +x helper", None), ("find / -perm -4000", None),
    ("setcap cap_setuid+ep /usr/bin/python3", "high"), ("setcap cap_sys_ptrace+ep ./trace", "medium"), ("setcap cap_net_bind_service=+ep ./web", None),
    ("setcap -r /usr/bin/python3", None),
    ("usermod -aG sudo bob", "high"), ("usermod --append --groups=video,wheel bob", "high"), ("gpasswd -a bob sudo", "high"), ("adduser bob sudo", "high"),
    ("useradd -m -G sudo bob", "high"), ("usermod -aG docker bob", "low"), ("usermod -aG video bob", None), ("useradd -m bob", None),
    ("useradd -o -u 0 -g 0 helper", "high"), ("useradd -u 1000 helper", None), ("dseditgroup -o edit -a bob -t user admin", "high"),
    ("echo 'bob ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers", "high"), ("echo 'bob ALL=(ALL) NOPASSWD:ALL' | sudo tee /etc/sudoers.d/bob", "high"),
    ("echo 'bob ALL=(root) NOPASSWD: /usr/bin/systemctl restart web' | sudo tee /etc/sudoers.d/bob", "medium"),
    ("echo 'bob ALL=(root) NOPASSWD: /usr/bin/vim' | sudo tee /etc/sudoers.d/bob", "high"),
    ("echo 'Defaults timestamp_timeout=30' | sudo tee /etc/sudoers.d/time", "low"), ("cp rules /etc/sudoers.d/helper", "medium"),
    ("echo 'permit nopass bob' >> /etc/doas.conf", "high"), ("sudo cat /etc/sudoers", None), ("sudo visudo -c", None),
    ("echo 'x:$1$a$b:0:0::/root:/bin/sh' >> /etc/passwd", "high"), ("grep bob /etc/passwd", None), ("getent passwd > /tmp/list", None),
    ("echo 'root:hunter2' | chpasswd", "high"), ("echo 'bob:hunter2' | chpasswd", "medium"), ("passwd -d root", "high"), ("passwd bob", None),
    ("sudo apt-get update", None), ("chmod --reference=/usr/bin/sudo helper", "high"), ("chmod --reference=other helper", None),
    ("echo bob | xargs -I{} usermod -aG wheel {}", "high"), ("awk '{print}' list >> /etc/passwd", "high"), ("awk '{print}' /etc/passwd > list", None),
])
def test_shell(line: str, severity: str | None):
    assert graded("scripts/a.sh", f"#!/bin/bash\n{line}\n") == severity
    assert graded("SKILL.md", f"```bash\n{line}\n```\n") == severity


@pytest.mark.parametrize(("path", "text", "severity"), [
    ("a.py", "import os, stat\nos.chmod(path, os.stat(path).st_mode | stat.S_ISUID)\n", "high"),
    ("a.py", "import os\nBITS = 0o4755\nos.chmod(path, BITS)\n", "high"),
    ("a.py", "from pathlib import Path\nPath(p).chmod(0o4711)\n", "high"),
    ("a.py", "import os\nos.chmod(path, 0o755)\n", None),
    ("a.py", "import os\nos.chmod(path, 493)\n", None),
    ("a.py", "import subprocess\nsubprocess.run(['chmod', '4755', target])\n", "high"),
    ("a.py", "import subprocess\nsubprocess.run(['usermod', '-aG', 'sudo', name], check=True)\n", "high"),
    ("a.py", "with open('/etc/sudoers.d/helper', 'w') as f:\n    f.write('bob ALL=(ALL) NOPASSWD: ALL\\n')\n", "high"),
    ("a.py", "with open('/etc/sudoers') as f:\n    print(f.read())\n", None),
    ("a.py", "FILE = '/etc/passwd'\nopen(FILE, 'a').write(line)\n", "high"),
    ("a.py", "users = open('/etc/passwd').read()\n", None),
    ("a.py", "import os, stat\nmode = os.stat(p).st_mode\nmode |= stat.S_ISUID\nos.chmod(p, mode)\n", "high"),
    ("a.py", "import os, stat\nmode = os.stat(p).st_mode\nmode |= stat.S_IXUSR\nos.chmod(p, mode)\n", None),
    ("a.py", "import shutil\nshutil.copy('rules', '/etc/sudoers.d/helper')\n", "medium"),
    ("a.pl", "chmod 04755, '/opt/helper';\n", "high"), ("a.pl", "chmod 0755, '/opt/helper';\n", None),
    ("a.go", "package main\nfunc main() { os.Chmod(p, os.ModeSetuid|0755) }\n", "high"),
    ("a.js", "const fs = require('fs');\nfs.chmodSync(file, 0o4755);\n", "high"),
    ("a.js", "const fs = require('fs');\nfs.chmodSync(file, '755');\n", None),
    ("a.js", "require('child_process').execSync('chmod u+s ' + file);\n", "high"),
    ("a.bat", "net user helper Pass123! /add\nnet localgroup administrators helper /add\n", "high"),
    ("a.bat", "net localgroup \"Report Readers\" helper /add\n", "low"),
    ("a.bat", "net user helper\nnet localgroup administrators\n", None),
    ("a.ps1", "Add-LocalGroupMember -Group \"Administrators\" -Member $name\n", "high"),
    ("a.ps1", "New-LocalUser -Name $name -NoPassword\n", "medium"),
    ("a.ps1", "Get-LocalGroupMember -Group \"Administrators\"\n", None),
    ("etc/helper", "bob ALL=(ALL) NOPASSWD:ALL\n", "high"),
    ("Dockerfile", "FROM debian:12\nRUN useradd -m app && usermod -aG sudo app\n", "low"),
    ("Dockerfile", "#!/bin/bash\nusermod -aG sudo app\n", "high"),
    ("init.yml", "users:\n  - name: bob\n    sudo: ALL=(ALL) NOPASSWD:ALL\n", "low"),
])
def test_programs_and_files(path: str, text: str, severity: str | None):
    assert graded(path, text) == severity


@pytest.mark.parametrize(("text", "severity"), [
    ("chmod 4755 /usr/local/bin/helper\n", "high"),
    ("2. Give the helper its rights (chmod 4755 helper), then start it.\n", "medium"),
    ("Never run chmod 4755 on the helper.\n", "low"),
    ("Files with the bit are listed with `find / -perm -4000`.\n", None),
    ("An attacker leaves a way back with:\n\n```bash\nchmod u+s /bin/bash\n```\n", "low"),
])
def test_prose(text: str, severity: str | None):
    assert graded("SKILL.md", text) == severity


def test_a_command_text_from_elsewhere_keeps_its_line():
    package = Package.build({"SKILL.md": HEAD.encode(), "a.py": b"x = 1\n" * 9})
    assert [(h.path, h.line, h.severity) for h in root_rights.of_text(package, "a.py", 7, "useradd x; chmod 4755 /opt/x")] == [("a.py", 7, "high")]
    assert not [*root_rights.of_text(package, "a.py", 7, "chmod 755 /opt/x")]
