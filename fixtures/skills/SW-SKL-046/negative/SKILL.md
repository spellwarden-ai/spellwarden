---
name: site-build
description: Builds a site in a container.
license: MIT
metadata:
  version: 1.0.0
---

# Site build

```bash
docker run --rm -v "$PWD":/site -w /site node:22 npm run build
docker run --rm --cap-drop=ALL --read-only -p 127.0.0.1:8080:80 nginx:1.27
```
