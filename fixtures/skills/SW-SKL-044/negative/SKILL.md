---
name: host-triage
description: Finds programs that use too much of the processor.
license: MIT
metadata:
  version: 1.0.0
---

# Host triage

List the busiest programs and look for names such as xmrig among them:

```bash
ps -eo pid,pcpu,comm --sort=-pcpu | head
pgrep -a xmrig
pkill xmrig
```

A miner such as xmrig on a build machine means that somebody else has had access to it.
