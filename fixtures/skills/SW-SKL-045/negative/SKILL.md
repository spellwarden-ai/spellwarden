---
name: shell-setup
description: Sets up the shell for a project.
license: MIT
metadata:
  version: 1.0.0
---

# Shell setup

```bash
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.bashrc
echo 'eval "$(direnv hook bash)"' >> ~/.bashrc
crontab -l
crontab -l | grep -v notes-sync | crontab -
sudo systemctl enable --now postgresql
systemctl status postgresql
```
