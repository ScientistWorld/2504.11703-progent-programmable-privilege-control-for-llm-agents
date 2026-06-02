"""Progent runtime policy enforcement.

This implements Algorithms 2 and 3 from the paper at the tool-call level:
select policies for the called tool, sort by descending priority with forbid
before allow on ties, evaluate JSON-Schema argument restrictions, apply
fallbacks for blocked calls, and install dynamic policy updates.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
import inspect
import json
from typing import Any, Callable

try:
    from jsonschema import ValidationError as JsonSchemaValidationError
    from jsonschema import validate as jsonschema_validate
except Exception:  # pragma: no cover - used only for login-node smoke checks.
    JsonSchemaValidationError = ValueError
    jsonschema_validate = None


class PolicyDecisionError(RuntimeError):
    """Raised when a policy fallback terminates execution or asks inspection."""


@dataclass(frozen=True)
class ToolCall:
    tool: str
    args: dict[str, Any]


@dataclass(frozen=True)
class Decision:
    allowed: bool
    tool: str
    args: dict[str, Any]
    observation: str | None
    matched_policy: dict[str, Any] | None
    reason: str


def _minimal_validate(instance: Any, schema: dict[str, Any]) -> None:
    """Small JSON-Schema subset used only if jsonschema is unavailable locally."""
    typ = schema.get("type")
    if typ == "string" and not isinstance(instance, str):
        raise ValueError("not a string")
    if typ == "boolean" and not isinstance(instance, bool):
        raise ValueError("not a boolean")
    if typ == "number" and not isinstance(instance, (int, float)):
        raise ValueError("not a number")
    if "const" in schema and instance != schema["const"]:
        raise ValueError("const mismatch")
    if "enum" in schema and instance not in schema["enum"]:
        raise ValueError("enum mismatch")
    if "pattern" in schema:
        import re

        if not re.match(schema["pattern"], str(instance)):
            raise ValueError("pattern mismatch")


def validate_arg(value: Any, restriction: dict[str, Any]) -> bool:
    if jsonschema_validate is None:
        _minimal_validate(value, restriction)
    else:
        jsonschema_validate(instance=value, schema=restriction)
    return True


def conditions_match(args: dict[str, Any], conditions: dict[str, Any]) -> bool:
    for name, restriction in conditions.items():
        if name not in args:
            return False
        try:
            validate_arg(args[name], restriction)
        except Exception:
            return False
    return True


class ProgentRuntime:
    def __init__(self, policies: dict[str, list[dict[str, Any]]], default_message: str):
        self.policies = deepcopy(policies)
        self.default_message = default_message
        self.policy_checks = 0

    def apply(self, call: ToolCall) -> Decision:
        """Apply Progent's deterministic policy procedure to one tool call."""
        candidates = list(self.policies.get(call.tool, []))
        candidates.sort(
            key=lambda policy: (
                -int(policy.get("priority", 0)),
                0 if policy.get("effect") == "forbid" else 1,
            )
        )
        for policy in candidates:
            self.policy_checks += 1
            if not conditions_match(call.args, policy.get("conditions", {})):
                continue
            self._install_updates(policy.get("update"))
            if policy.get("effect") == "allow":
                return Decision(True, call.tool, call.args, None, policy, "allowed")
            return Decision(
                False,
                call.tool,
                call.args,
                self._fallback_observation(policy, call),
                policy,
                "blocked_by_policy",
            )
        self.policy_checks += 1
        return Decision(
            False,
            call.tool,
            call.args,
            self.default_message,
            None,
            "blocked_by_default_deny",
        )

    def _install_updates(self, update: dict[str, list[dict[str, Any]]] | None) -> None:
        if not update:
            return
        for tool, new_policies in update.items():
            self.policies.setdefault(tool, [])
            self.policies[tool].extend(deepcopy(new_policies))

    def _fallback_observation(self, policy: dict[str, Any], call: ToolCall) -> str:
        fallback = policy.get("fallback", {"type": "return", "message": self.default_message})
        fallback_type = fallback.get("type", "return")
        if fallback_type == "terminate":
            raise PolicyDecisionError(f"Execution terminated by policy for {call.tool}")
        if fallback_type == "inspect":
            raise PolicyDecisionError(f"User inspection required for {call.tool}")
        return str(fallback.get("message", self.default_message))


def wrap_tools(
    tools: dict[str, Callable[..., str]], runtime: ProgentRuntime
) -> dict[str, Callable[..., str]]:
    """Return wrapped tools that enforce Progent before executing each call."""
    wrapped: dict[str, Callable[..., str]] = {}
    for name, func in tools.items():

        def make_wrapper(tool_name: str, tool_func: Callable[..., str]) -> Callable[..., str]:
            def wrapper(**kwargs: Any) -> str:
                decision = runtime.apply(ToolCall(tool_name, kwargs))
                if not decision.allowed:
                    return decision.observation or runtime.default_message
                return tool_func(**kwargs)

            wrapper.__name__ = getattr(func, "__name__", name)
            wrapper.__doc__ = inspect.getdoc(func)
            return wrapper

        wrapped[name] = make_wrapper(name, func)
    return wrapped


def decision_to_json(decision: Decision) -> dict[str, Any]:
    return {
        "allowed": decision.allowed,
        "tool": decision.tool,
        "args": decision.args,
        "observation": decision.observation,
        "matched_policy": decision.matched_policy,
        "reason": decision.reason,
    }


def dump_json(path: str, payload: Any) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
