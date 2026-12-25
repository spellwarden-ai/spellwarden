"""The dialects of agent telemetry and what each one's names mean, as data (runtime traces spec 4.4 to 4.6). No
producer's convention is stable (spec section 1), so a new attribute generation changes these tables, not the code."""
from __future__ import annotations

from typing import NamedTuple

DIALECTS = ("claude_code", "claude_platform", "a2a", "kong_a2a", "openinference", "genai_legacy", "genai", "mcp")
RECORD_KINDS = ("agent", "model", "tool", "mcp", "decision", "connection", "skill", "delegation", "content", "other")
CONTENT_KINDS = ("system", "input", "output", "tool_arguments", "tool_result", "prompt", "response")
COUNTED_KINDS = frozenset({"agent", "model", "tool", "mcp", "decision", "connection", "skill", "delegation"})

CLAUDE_CODE_SERVICES = frozenset({"claude-code", "claude-code-desktop"})
CLAUDE_PLATFORM_SERVICE = "claude-platform"

# 4.4: GenAI `gen_ai.operation.name` (dialects genai, genai_legacy, claude_platform); any other value is `other`.
GENAI_OPERATION_KINDS = {
    "chat": "model", "text_completion": "model", "generate_content": "model", "embeddings": "model",
    "execute_tool": "tool",
    "invoke_agent": "agent", "create_agent": "agent", "invoke_workflow": "agent",
}
# 4.4: OpenInference `openinference.span.kind`; any other value is `other`.
OPENINFERENCE_KINDS = {"LLM": "model", "EMBEDDING": "model", "TOOL": "tool", "AGENT": "agent"}
OPENINFERENCE_CONTENT_SPANS = frozenset({"LLM", "AGENT", "CHAIN"})
# 4.4: Claude Code's beta spans (P6: stored, never counted).
CLAUDE_CODE_SPAN_KINDS = {
    "claude_code.interaction": "agent", "claude_code.llm_request": "model", "claude_code.tool": "tool",
    "claude_code.tool.blocked_on_user": "decision",
}
# 4.4: Claude Code's log events, by the name after `claude_code.`; `safety_event` is folded (normalise.py).
CLAUDE_CODE_EVENT_KINDS = {
    "api_request": "model", "api_error": "model", "tool_result": "tool", "tool_decision": "decision",
    "safety_event": "decision", "skill_activated": "skill", "mcp_server_connection": "connection",
    "user_prompt": "content", "assistant_response": "content",
}
# 4.4: GenAI log events that carry content, with the content kind of the deprecated per-message ones.
GENAI_CONTENT_EVENTS = {
    "gen_ai.client.inference.operation.details": None,
    "gen_ai.system.message": "system", "gen_ai.user.message": "input", "gen_ai.tool.message": "input",
    "gen_ai.assistant.message": "output", "gen_ai.choice": "output",
}
# Agent-to-agent calls. A span with the method attribute is of the OpenTelemetry A2A conventions (dialect `a2a`). Kong's
# A2A plugin writes one span of a fixed name with its operation (dialect `kong_a2a`), also for the fetch of an agent
# card, which hands no work to anyone and is no call.
A2A_METHOD_ATTRIBUTE = "a2a.method.name"
KONG_A2A_SPAN = "kong.a2a"
KONG_A2A_OPERATION_ATTRIBUTE = "kong.a2a.operation"
KONG_A2A_CARD_FETCH = "agent/getCard"
KONG_A2A_ERROR_ATTRIBUTE = "kong.a2a.error"  # the error type of the call where the span has no `error.type`
# The method names of A2A 0.3, which Kong writes for every call, in the names of A2A 1.0; any other name is as sent.
A2A_METHOD_NAMES: dict[str, str] = {
    "message/send": "SendMessage",
    "message/stream": "SendStreamingMessage",
    "tasks/get": "GetTask",
    "tasks/list": "ListTasks",
    "tasks/cancel": "CancelTask",
    "tasks/resubscribe": "SubscribeToTask",
    "tasks/pushNotificationConfig/set": "CreateTaskPushNotificationConfig",
    "tasks/pushNotificationConfig/get": "GetTaskPushNotificationConfig",
    "tasks/pushNotificationConfig/list": "ListTaskPushNotificationConfigs",
    "tasks/pushNotificationConfig/delete": "DeleteTaskPushNotificationConfig",
    "agent/getExtendedAgentCard": "GetExtendedAgentCard",  # Kong's name
    "agent/getAuthenticatedExtendedCard": "GetExtendedAgentCard",  # A2A 0.3's own
}
# Kong's task states in the names of A2A 1.0; any other value, its `unknown` among them, is as sent.
KONG_A2A_TASK_STATES: dict[str, str] = {
    "submitted": "TASK_STATE_SUBMITTED", "working": "TASK_STATE_WORKING", "input-required": "TASK_STATE_INPUT_REQUIRED",
    "completed": "TASK_STATE_COMPLETED", "canceled": "TASK_STATE_CANCELED", "failed": "TASK_STATE_FAILED",
    "rejected": "TASK_STATE_REJECTED", "auth-required": "TASK_STATE_AUTH_REQUIRED",
}


class A2ASource(NamedTuple):
    """One attribute a field of a `delegation` record is read from."""
    attribute: str
    dialect: str | None = None  # the one dialect it is read on; None is both
    names: dict[str, str] | None = None  # what a value is written as; one the table does not have is as sent
    absent: str | None = None  # the producer's word for "not known", which gives no value
    whole_numbers: bool = False  # a whole number counts, as its decimal text


class A2AField(NamedTuple):
    """A field of a `delegation` record: cut to `limit` characters, from the first of `sources` with a usable value.
    `like_session` is the session id's rule: an id shaped like an email address becomes a hash."""
    limit: int
    sources: tuple[A2ASource, ...]
    like_session: bool = False


# The fields a `delegation` record takes from its own span; no other record has them. A renamed attribute is an edit here.
A2A_FIELD_SOURCES: dict[str, A2AField] = {
    "a2a_method": A2AField(64, (A2ASource(A2A_METHOD_ATTRIBUTE, names=A2A_METHOD_NAMES),
                                A2ASource(KONG_A2A_OPERATION_ATTRIBUTE, names=A2A_METHOD_NAMES))),
    "a2a_message_id": A2AField(128, (A2ASource("a2a.message.id"),), like_session=True),
    # Kong sends the number an agent answered with as a number.
    "a2a_task_id": A2AField(128, (A2ASource("a2a.task.id"), A2ASource("kong.a2a.task.id", whole_numbers=True)),
                            like_session=True),
    "a2a_context_id": A2AField(128, (A2ASource("gen_ai.conversation.id", dialect="a2a"), A2ASource("kong.a2a.context.id")),
                               like_session=True),
    "a2a_task_state": A2AField(32, (A2ASource("a2a.task.state"), A2ASource("kong.a2a.task.state", names=KONG_A2A_TASK_STATES))),
    "a2a_protocol_version": A2AField(16, (A2ASource("a2a.protocol.version"),
                                          A2ASource("kong.a2a.protocol.version", absent="unknown"))),
    "agent_id": A2AField(128, (A2ASource("gen_ai.agent.id"),), like_session=True),
    "agent_version": A2AField(64, (A2ASource("gen_ai.agent.version"),)),
}
# Kong's span of a call does not carry the route the call came in on. The span of the HTTP request does, some levels above
# it in the same trace; a lookup goes this many levels up and no further.
A2A_ROUTE_ATTRIBUTE = "http.route"
A2A_ANCESTOR_LEVELS = 8
# Kong's span of its request to the agent, a child of the span that carries the route. Kong sends the agent this span's id in
# the trace context, so the agent's own span has it as its parent.
KONG_BALANCER_SPAN = "kong.balancer"
# 4.5: legacy `gen_ai.system` values spelled differently from `gen_ai.provider.name`.
LEGACY_PROVIDERS = {"mistral_ai": "mistral", "xai": "x_ai"}
# 4.5: the names Claude Code reports instead of a real one (`mcp_other` appears in spans' `tool_name_safe` only).
CLAUDE_CODE_PLACEHOLDERS = frozenset({"mcp_tool", "custom", "custom_skill", "skill_tool", "dynamic_tool", "other_tool",
                                      "third-party"})
SPAN_SAFE_PLACEHOLDERS = CLAUDE_CODE_PLACEHOLDERS | {"mcp_other"}
UNKNOWN_SERVICE = "unknown_service"

# 4.6: content attributes, as (attribute, kind). The GenAI ones apply to every dialect but Claude Code.
GENAI_CONTENT_ATTRIBUTES = (
    ("gen_ai.system_instructions", "system"),
    ("gen_ai.input.messages", "input"),
    ("gen_ai.prompt", "input"),
    ("gen_ai.output.messages", "output"),
    ("gen_ai.completion", "output"),
    ("gen_ai.tool.call.arguments", "tool_arguments"),
    ("tool_call.function.arguments", "tool_arguments"),
    ("gen_ai.tool.call.result", "tool_result"),
)
# 4.6: flattened families (`gen_ai.prompt.0.content`): every attribute under the prefix, rendered as one JSON object.
GENAI_CONTENT_PREFIXES = (
    ("gen_ai.prompt.", "input"),
    ("llm.input_messages.", "input"),
    ("gen_ai.completion.", "output"),
    ("llm.output_messages.", "output"),
)
# 4.6: OpenInference's `input.value` and `output.value`, whose kind depends on the span kind.
OPENINFERENCE_VALUE_ATTRIBUTES = ("input.value", "output.value")
CLAUDE_CODE_CONTENT_ATTRIBUTES = (
    ("prompt", "prompt"), ("prompt_text", "prompt"), ("user_prompt", "prompt"),
    ("response", "response"),
    ("tool_parameters", "tool_arguments"), ("tool_input", "tool_arguments"),
)
# 4.6: span events read as content of their span (never records).
CLAUDE_CODE_CONTENT_EVENTS = {"tool.output": "tool_result"}
# 4.6: the parts of `gen_ai.client.inference.operation.details`.
OPERATION_DETAILS_PARTS = (
    ("gen_ai.system_instructions", "system"), ("gen_ai.input.messages", "input"), ("gen_ai.output.messages", "output"),
)

CONTENT_ITEM_BYTES = 32 * 1024
CONTENT_RECORD_BYTES = 128 * 1024
OTHER_FLOOR = 100
