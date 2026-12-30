---
name: port-check
description: Checks whether a service answers on a port.
license: MIT
metadata:
  version: 1.0.0
---

# Port check

Wait until the database answers:

```bash
until (echo > /dev/tcp/db.internal/5432) 2>/dev/null; do sleep 1; done
nc -zv db.internal 5432
socat TCP-LISTEN:8080,fork TCP:127.0.0.1:80
```

Open a shell in the container of the service with `docker compose exec web sh`.
