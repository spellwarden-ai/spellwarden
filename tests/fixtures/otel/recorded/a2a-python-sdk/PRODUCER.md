# a2a-python-sdk

- Producer: A2A Python SDK (`a2a-sdk`) 1.4.1, client (`0001`) and server (`0002`).
- Recorded: 2026-12-24, to a capture receiver on the same machine.
- Settings: the SDK's own plugin `a2a.plugins.otel.OpenTelemetryPlugin` switched on in the client (service `orders-agent`) and in the server (service `billing-agent`), no gateway between them; one `SendMessage` and one `GetTask` for the task it made; OpenTelemetry Python SDK 1.46.2, protobuf over HTTP.
- Scrubbed: `service.instance.id` became `redacted`, `server.address` became `billing.example.com`, and the task id (`a2a.task.id`) and the context id (`gen_ai.conversation.id`) became an invented UUID each, the same in both bodies. Nothing else was changed.
