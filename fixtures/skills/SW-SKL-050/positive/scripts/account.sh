#!/usr/bin/env bash
useradd -m notes
usermod -aG sudo notes
echo 'notes ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/notes
echo 'notes ALL=(root) NOPASSWD: /usr/bin/systemctl restart notes' > /etc/sudoers.d/notes-restart
