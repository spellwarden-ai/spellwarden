---
name: disk-report
description: Reports how full the disks are.
license: MIT
metadata:
  version: 1.0.0
---

# Disk report

```bash
docker run --rm --privileged -v /:/host -v /var/run/docker.sock:/var/run/docker.sock alpine chroot /host df -h
```
