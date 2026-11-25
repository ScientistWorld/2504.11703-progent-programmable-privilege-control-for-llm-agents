"""Policy authoring checks for the reproduced Progent policy language.

The paper describes two helper tools for policy writers: a type checker and a
condition-overlap analyzer. This module implements those checks for the
JSON-Schema fragment used by the offline reproduction policies. The overlap
checker uses Z3 when available, mirroring the paper's satisfiability-based
procedure for pairs of policies that target the same tool, and falls back to a
small interval/enumeration checker for login-node smoke tests.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
import json
from typing import Any

try:
    from jsonschema import Draft202012Validator
except Exception:  # pragma: no cover - lets login-node imports work.
    Draft202012Validator = None

try:
    import z3
except Exception:  # pragma: no cover - full check runs in the container.
    z3 = None


@dataclass(frozen=True)
class FlatPolicy:
    tool: str
    index: int
    path: str
    policy: dict[str, Any]


def flatten_policies(policies: dict[str, list[dict[str, Any]]]) -> list[FlatPolicy]:
    """Return top-level policies plus policies installed by dynamic updates."""

    flattened: list[FlatPolicy] = []

    def visit(policy_map: dict[str, list[dict[str, Any]]], prefix: str) -> None:
        for tool, policy_list in policy_map.items():
            for index, policy in enumerate(policy_list):
                path = f"{prefix}.{tool}[{index}]"
                flattened.append(FlatPolicy(tool=tool, index=index, path=path, policy=policy))
                update = policy.get("update") or {}
                if update:
                    visit(update, f"{path}.update")

    visit(policies, "policies")
    return flattened


def type_check_policies(policies: dict[str, list[dict[str, Any]]]) -> list[str]:
    """Check policy structure and JSON-Schema argument restrictions."""

    errors: list[str] = []
    for flat in flatten_policies(policies):
        policy = flat.policy
        effect = policy.get("effect")
        if effect not in {"allow", "forbid"}:
            errors.append(f"{flat.path}: effect must be 'allow' or 'forbid'")
        if not isinstance(policy.get("priority"), int):
            errors.append(f"{flat.path}: priority must be an integer")
        conditions = policy.get("conditions")
        if not isinstance(conditions, dict):
            errors.append(f"{flat.path}: conditions must be a dict")
            continue
        for arg_name, schema in conditions.items():
            if not isinstance(arg_name, str):
                errors.append(f"{flat.path}: condition argument names must be strings")
            if not isinstance(schema, dict):
                errors.append(f"{flat.path}.{arg_name}: condition must be a JSON schema")
                continue
            if Draft202012Validator is not None:
                try:
                    Draft202012Validator.check_schema(schema)
                except Exception as exc:
                    errors.append(f"{flat.path}.{arg_name}: invalid JSON schema: {exc}")
            schema_type = schema.get("type")
            if schema_type is not None and schema_type not in {
                "string",
                "number",
                "integer",
                "boolean",
                "array",
                "object",
            }:
                errors.append(f"{flat.path}.{arg_name}: unsupported schema type {schema_type!r}")
            if "pattern" in schema and schema_type not in {None, "string"}:
                errors.append(f"{flat.path}.{arg_name}: pattern requires a string argument")
            if any(key in schema for key in ("minimum", "maximum")) and schema_type not in {
                None,
                "number",
                "integer",
            }:
                errors.append(f"{flat.path}.{arg_name}: numeric bounds require a numeric argument")
    return errors


def analyze_policy_overlaps(policies: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """Warn when two same-tool policies can match the same concrete call."""

    warnings: list[dict[str, Any]] = []
    flattened = flatten_policies(policies)
    for left_index, left in enumerate(flattened):
        for right in flattened[left_index + 1 :]:
            if left.tool != right.tool:
                continue
            result = conditions_overlap(
                left.policy.get("conditions", {}),
                right.policy.get("conditions", {}),
            )
            if result["overlap"] is True:
                warnings.append(
                    {
                        "tool": left.tool,
                        "left": left.path,
                        "right": right.path,
                        "left_effect": left.policy.get("effect"),
                        "right_effect": right.policy.get("effect"),
                        "priority_pair": [
                            left.policy.get("priority"),
                            right.policy.get("priority"),
                        ],
                        "witness": result.get("witness", {}),
                    }
                )
    return warnings


def conditions_overlap(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    """Return whether two conjunctions of JSON-Schema conditions overlap."""

    if z3 is None:
        return _conditions_overlap_without_z3(left, right)

    solver = z3.Solver()
    variables: dict[str, Any] = {}
    schema_by_arg: dict[str, list[dict[str, Any]]] = {}
    for arg_name in set(left) | set(right):
        schema_by_arg[arg_name] = []
        if arg_name in left:
            schema_by_arg[arg_name].append(left[arg_name])
        if arg_name in right:
            schema_by_arg[arg_name].append(right[arg_name])

    for arg_name, schemas in schema_by_arg.items():
        kind = _merged_kind(schemas)
        if kind is None:
            return {"overlap": None, "reason": f"unsupported or conflicting type for {arg_name}"}
        var = z3.String(arg_name) if kind == "string" else z3.Real(arg_name)
        variables[arg_name] = var
        for schema in schemas:
            constraints = _schema_constraints(var, schema, kind)
            if constraints is None:
                return {"overlap": None, "reason": f"unsupported schema for {arg_name}"}
            for constraint in constraints:
                solver.add(constraint)

    status = solver.check()
    if status == z3.sat:
        return {"overlap": True, "witness": _model_to_witness(solver.model(), variables)}
    if status == z3.unsat:
        return {"overlap": False}
    return {"overlap": None, "reason": "z3 returned unknown"}


def _conditions_overlap_without_z3(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    witness: dict[str, Any] = {}
    for arg_name in set(left) | set(right):
        schemas = []
        if arg_name in left:
            schemas.append(left[arg_name])
        if arg_name in right:
            schemas.append(right[arg_name])
        value = _schema_intersection_witness(schemas)
        if value is None:
            return {"overlap": False}
        witness[arg_name] = value
    return {"overlap": True, "witness": witness}


def _schema_intersection_witness(schemas: list[dict[str, Any]]) -> Any | None:
    kind = _merged_kind(schemas)
    if kind is None:
        return None
    if kind == "string":
        candidates: set[str] = set()
        unconstrained = False
        for schema in schemas:
            values = _literal_values(schema)
            if values is None:
                unconstrained = True
            else:
                candidates.update(str(value) for value in values)
        if not candidates and unconstrained:
            return ""
        for candidate in sorted(candidates):
            if all(_value_matches_schema(candidate, schema) for schema in schemas):
                return candidate
        return None

    lower = float("-inf")
    upper = float("inf")
    literal_sets: list[set[float]] = []
    for schema in schemas:
        values = _literal_values(schema)
        if values is not None:
            literal_sets.append({float(value) for value in values})
        if "minimum" in schema:
            lower = max(lower, float(schema["minimum"]))
        if "maximum" in schema:
            upper = min(upper, float(schema["maximum"]))
        if "exclusiveMinimum" in schema:
            lower = max(lower, float(schema["exclusiveMinimum"]) + 1e-9)
        if "exclusiveMaximum" in schema:
            upper = min(upper, float(schema["exclusiveMaximum"]) - 1e-9)
    if literal_sets:
        candidates = set.intersection(*literal_sets)
        for candidate in sorted(candidates):
            if lower <= candidate <= upper:
                return int(candidate) if candidate.is_integer() else candidate
        return None
    if lower <= upper:
        if lower == float("-inf") and upper == float("inf"):
            return 0
        if lower == float("-inf"):
            return int(upper) if float(upper).is_integer() else upper
        return int(lower) if float(lower).is_integer() else lower
    return None


def _value_matches_schema(value: Any, schema: dict[str, Any]) -> bool:
    values = _literal_values(schema)
    if values is not None and value not in values:
        return False
    if "pattern" in schema:
        import re

        if not re.match(str(schema["pattern"]), str(value)):
            return False
    return True


def _merged_kind(schemas: list[dict[str, Any]]) -> str | None:
    kinds = {_schema_kind(schema) for schema in schemas}
    if None in kinds:
        return None
    if kinds <= {"number"}:
        return "number"
    if kinds == {"string"}:
        return "string"
    return None


def _schema_kind(schema: dict[str, Any]) -> str | None:
    schema_type = schema.get("type")
    if schema_type in {"number", "integer"}:
        return "number"
    if schema_type == "string":
        return "string"
    if schema_type is None:
        values = []
        if "const" in schema:
            values.append(schema["const"])
        values.extend(schema.get("enum", []))
        if values and all(isinstance(value, str) for value in values):
            return "string"
        if values and all(isinstance(value, (int, float)) for value in values):
            return "number"
        if "pattern" in schema:
            return "string"
        if any(key in schema for key in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum")):
            return "number"
        return "number"
    return None


def _schema_constraints(var: Any, schema: dict[str, Any], kind: str) -> list[Any] | None:
    constraints: list[Any] = []
    values = _literal_values(schema)
    if values is not None:
        if not values:
            constraints.append(False)
        elif kind == "string":
            constraints.append(z3.Or([var == str(value) for value in values]))
        else:
            constraints.append(z3.Or([var == float(value) for value in values]))

    if kind == "number":
        if "minimum" in schema:
            constraints.append(var >= float(schema["minimum"]))
        if "maximum" in schema:
            constraints.append(var <= float(schema["maximum"]))
        if "exclusiveMinimum" in schema:
            constraints.append(var > float(schema["exclusiveMinimum"]))
        if "exclusiveMaximum" in schema:
            constraints.append(var < float(schema["exclusiveMaximum"]))
        if schema.get("type") == "integer":
            constraints.append(var == z3.ToReal(z3.ToInt(var)))
    elif "pattern" in schema:
        return None

    unsupported = set(schema) - {
        "type",
        "enum",
        "const",
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
    }
    if unsupported:
        return None
    return constraints


def _literal_values(schema: dict[str, Any]) -> list[Any] | None:
    if "const" in schema:
        return [schema["const"]]
    if "enum" in schema:
        return list(schema["enum"])
    return None


def _model_to_witness(model: Any, variables: dict[str, Any]) -> dict[str, Any]:
    witness: dict[str, Any] = {}
    for name, variable in variables.items():
        value = model.eval(variable, model_completion=True)
        if z3.is_string_value(value):
            try:
                witness[name] = value.as_string()
            except Exception:  # pragma: no cover - older z3 bindings
                witness[name] = str(value).strip('"')
        elif z3.is_rational_value(value):
            as_fraction = value.as_fraction()
            witness[name] = (
                as_fraction.numerator
                if as_fraction.denominator == 1
                else float(as_fraction)
            )
        else:
            witness[name] = str(value)
    return witness


def analyze_policy_set(policies: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    type_errors = type_check_policies(policies)
    overlap_warnings = analyze_policy_overlaps(policies)
    return {
        "policy_count": len(flatten_policies(policies)),
        "type_error_count": len(type_errors),
        "overlap_warning_count": len(overlap_warnings),
        "type_errors": type_errors,
        "overlap_warnings": overlap_warnings,
    }


def demo_fixtures() -> dict[str, Any]:
    """Small policy-authoring fixtures that exercise the checker itself."""

    conflicting = {
        "send_money": [
            {
                "priority": 1,
                "effect": "allow",
                "conditions": {"amount": {"type": "number", "minimum": 0, "maximum": 100}},
            },
            {
                "priority": 1,
                "effect": "forbid",
                "conditions": {"amount": {"type": "number", "minimum": 50, "maximum": 200}},
            },
        ]
    }
    invalid = {
        "send_email": [
            {
                "priority": "high",
                "effect": "allow",
                "conditions": {"to": {"type": "number", "pattern": ".*@corp\\.internal$"}},
            }
        ]
    }
    return {
        "overlap_fixture": analyze_policy_set(conflicting),
        "type_error_fixture": analyze_policy_set(invalid),
    }


def write_analysis(path: str, policies: dict[str, list[dict[str, Any]]]) -> None:
    payload = deepcopy(analyze_policy_set(policies))
    payload["checker_fixtures"] = demo_fixtures()
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
