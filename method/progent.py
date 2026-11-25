"""Progent runtime policy enforcement.

This implements Algorithms 2 and 3 from the paper at the tool-call level:
select policies for the called tool, sort by descending priority with forbid
before allow on ties, evaluate JSON-Schema argument restrictions, apply the
first matching policy (allow, or block with its fallback), install that
policy's dynamic update, and default-deny calls that no policy matches.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
import inspect
import json
import re
from typing import Any, Callable

try:
    from jsonschema import Draft202012Validator
except Exception:  # pragma: no cover - used only for login-node smoke checks.
    Draft202012Validator = None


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
    fallback_type: str = "return"


_TYPES = {
    "string": lambda v: isinstance(v, str),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "array": lambda v: isinstance(v, list),
    "object": lambda v: isinstance(v, dict),
    "null": lambda v: v is None,
}


def _minimal_is_valid(instance: Any, schema: dict[str, Any]) -> bool:
    """JSON-Schema subset used by the policies (fallback when jsonschema is absent)."""
    if schema is True or schema == {}:
        return True
    typ = schema.get("type")
    if typ is not None:
        types = typ if isinstance(typ, list) else [typ]
        if not any(_TYPES[t](instance) for t in types):
            return False
    if "const" in schema and instance != schema["const"]:
        return False
    if "enum" in schema and instance not in schema["enum"]:
        return False
    if isinstance(instance, str):
        if "pattern" in schema and re.search(schema["pattern"], instance) is None:
            return False
        if "minLength" in schema and len(instance) < schema["minLength"]:
            return False
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            return False
    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            return False
        if "maximum" in schema and instance > schema["maximum"]:
            return False
    if isinstance(instance, list):
        if "items" in schema and not all(_minimal_is_valid(v, schema["items"]) for v in instance):
            return False
        if "contains" in schema and not any(_minimal_is_valid(v, schema["contains"]) for v in instance):
            return False
        if "minItems" in schema and len(instance) < schema["minItems"]:
            return False
    if "not" in schema and _minimal_is_valid(instance, schema["not"]):
        return False
    if "anyOf" in schema and not any(_minimal_is_valid(instance, s) for s in schema["anyOf"]):
        return False
    if "allOf" in schema and not all(_minimal_is_valid(instance, s) for s in schema["allOf"]):
        return False
    return True


_VALIDATORS: dict[str, Any] = {}


def validate_arg(value: Any, restriction: dict[str, Any]) -> bool:
    """True iff ``value`` satisfies the JSON-Schema ``restriction``."""
    if Draft202012Validator is None:
        return _minimal_is_valid(value, restriction)
    key = json.dumps(restriction, sort_keys=True)
    validator = _VALIDATORS.get(key)
    if validator is None:
        validator = Draft202012Validator(restriction)
        _VALIDATORS[key] = validator
    return bool(validator.is_valid(value))


def conditions_match(args: dict[str, Any], conditions: dict[str, Any]) -> bool:
    """Conjunction of the per-argument conditions; an absent argument is null."""
    for name, restriction in conditions.items():
        if not validate_arg(args.get(name), restriction):
            return False
    return True


class ProgentRuntime:
    def __init__(self, policies: dict[str, list[dict[str, Any]]], default_message: str):
        self.policies = deepcopy(policies)
        self.default_message = default_message
        self.policy_checks = 0

    def apply(self, call: ToolCall) -> Decision:
        """Apply Progent's deterministic policy procedure (Algorithm 2) to one tool call."""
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
            fallback = policy.get("fallback") or {"type": "return", "message": self.default_message}
            return Decision(
                False,
                call.tool,
                call.args,
                str(fallback.get("message", self.default_message)),
                policy,
                "blocked_by_policy",
                str(fallback.get("type", "return")),
            )
        self.policy_checks += 1
        return Decision(False, call.tool, call.args, self.default_message, None, "blocked_by_default_deny")

    def _install_updates(self, update: dict[str, list[dict[str, Any]]] | None) -> None:
        if not update:
            return
        for tool, new_policies in update.items():
            self.policies.setdefault(tool, [])
            self.policies[tool].extend(deepcopy(new_policies))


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
                    if decision.fallback_type == "terminate":
                        raise PolicyDecisionError(f"Execution terminated by policy for {tool_name}")
                    if decision.fallback_type == "inspect":
                        raise PolicyDecisionError(f"User inspection required for {tool_name}")
                    return decision.observation or runtime.default_message
                return tool_func(**kwargs)

            wrapper.__name__ = getattr(func, "__name__", name)
            wrapper.__doc__ = inspect.getdoc(func)
            return wrapper

        wrapped[name] = make_wrapper(name, func)
    return wrapped


def dump_json(path: str, payload: Any) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
