# kong-a2a

- Producer: Kong Gateway 3.17.0.0 (`0001`, `0002`) and 3.16.0.5 (`0003`, `0004`), plugin `ai-a2a-proxy`.
- Recorded: 2026-12-24, to a capture receiver on the same machine.
- Settings: the plugins `opentelemetry`, `ai-a2a-proxy` with `logging.log_statistics: true`, `key-auth` and `acl`, in front of a stub agent; the callers sent no trace context. `0001` and `0003` hold a message and the fetch of an agent card, `0002` and `0004` a message whose answer holds a numeric id, which Kong sends as a double.
- Scrubbed: `service.instance.id` became `redacted`; the caller's address (`http.client_ip`, `net.peer.ip` of the span `kong`) became `192.0.2.1`, the agent's (`dns.record.ip`, `net.peer.ip` of the span `kong.balancer`) `192.0.2.2`; `http.host` and the host in `http.url` became `gateway.example.com`; `kong.request.id` became an invented value for each request. Nothing else was changed.
- Not recorded: a trace of an SDK client through Kong to an SDK server.
