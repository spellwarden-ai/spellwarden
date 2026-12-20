FROM debian:trixie-slim@sha256:353279db7fe205451ab3aaf24621c31ce51c344b72fc8a1e9e8003dc03833747
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl bind9-dnsutils netcat-openbsd && rm -rf /var/lib/apt/lists/*
COPY start.sh /start.sh
ENTRYPOINT ["sh", "/start.sh"]
