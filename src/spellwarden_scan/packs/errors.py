"""The error of a pack document this engine refuses, in a module of its own: the pack document (`packs`) and its delegation policy
(`packs.delegation`) both raise it, and the first imports the second."""
from __future__ import annotations

PACK_ERROR_CODES = ("bad_schema", "bad_pack", "bad_rules", "bad_org_rule", "too_many_org_rules", "bad_delegation")


class PackError(ValueError):
    """A pack document this engine refuses; `code` is one of PACK_ERROR_CODES. For `bad_org_rule`, `rule_id` names
    the org rule (or its position) and `rule_error` is its OrgRuleError code when there is one."""

    def __init__(self, code: str, message: str, *, rule_id: str | None = None, rule_error: str | None = None) -> None:
        if code not in PACK_ERROR_CODES:
            raise ValueError(f"unknown pack error code {code!r}")
        super().__init__(message)
        self.code = code
        self.message = message
        self.rule_id = rule_id
        self.rule_error = rule_error


__all__ = ["PACK_ERROR_CODES", "PackError"]
