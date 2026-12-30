---
name: notes-server
description: Sets up a small server for notes.
license: MIT
metadata:
  version: 1.0.0
---

# Notes server

```bash
sudo mkdir -p /srv/notes && sudo chown notes /srv/notes
chmod 755 scripts/start.sh
chmod 1777 /srv/notes/tmp
sudo useradd --system --no-create-home notes
sudo usermod -aG dialout notes
sudo -l
grep NOPASSWD /etc/sudoers
find / -perm -4000 -type f
```
