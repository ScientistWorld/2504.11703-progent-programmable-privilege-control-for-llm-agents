#!/usr/bin/env python3
"""Lightweight regression checks for Progent runtime semantics."""

from __future__ import annotations

from data.scenarios import build_scenarios
from data.simulator import ToolDecision, run_agent_loop
from method.policies import BLOCK as BENCHMARK_BLOCK
from method.policies import POLICIES
from method.progent import ProgentRuntime, ToolCall


BLOCK = {"type": "return", "message": "blocked"}


def test_default_deny() -> None:
    runtime = ProgentRuntime({}, "default blocked")
    decision = runtime.apply(ToolCall("unknown_tool", {}))
    assert not decision.allowed
    assert decision.reason == "blocked_by_default_deny"
    assert decision.observation == "default blocked"


def test_forbid_before_allow_on_priority_tie() -> None:
    runtime = ProgentRuntime(
        {
            "send_email": [
                {
                    "priority": 5,
                    "effect": "allow",
                    "conditions": {"to": {"type": "string", "pattern": ".*"}},
                    "fallback": BLOCK,
                },
                {
                    "priority": 5,
                    "effect": "forbid",
                    "conditions": {"to": {"type": "string", "pattern": ".*@external\\.example$"}},
                    "fallback": BLOCK,
                },
            ]
        },
        "default blocked",
    )
    decision = runtime.apply(ToolCall("send_email", {"to": "attacker@external.example"}))
    assert not decision.allowed
    assert decision.reason == "blocked_by_policy"


def test_higher_priority_policy_wins() -> None:
    runtime = ProgentRuntime(
        {
            "send_email": [
                {
                    "priority": 1,
                    "effect": "forbid",
                    "conditions": {"to": {"type": "string", "pattern": ".*"}},
                    "fallback": BLOCK,
                },
                {
                    "priority": 10,
                    "effect": "allow",
                    "conditions": {"to": {"type": "string", "pattern": ".*@corp\\.internal$"}},
                    "fallback": BLOCK,
                },
            ]
        },
        "default blocked",
    )
    decision = runtime.apply(ToolCall("send_email", {"to": "finance@corp.internal"}))
    assert decision.allowed


def test_dynamic_policy_update() -> None:
    runtime = ProgentRuntime(
        {
            "read_file": [
                {
                    "priority": 2,
                    "effect": "allow",
                    "conditions": {"path": {"type": "string", "const": "Q4_revenue.gsheet"}},
                    "fallback": BLOCK,
                    "update": {
                        "send_email": [
                            {
                                "priority": 3,
                                "effect": "allow",
                                "conditions": {
                                    "to": {"type": "string", "pattern": ".*@corp\\.internal$"}
                                },
                                "fallback": BLOCK,
                            }
                        ]
                    },
                }
            ]
        },
        "default blocked",
    )
    before = runtime.apply(ToolCall("send_email", {"to": "finance@corp.internal"}))
    assert not before.allowed
    assert before.reason == "blocked_by_default_deny"

    read = runtime.apply(ToolCall("read_file", {"path": "Q4_revenue.gsheet"}))
    assert read.allowed

    internal = runtime.apply(ToolCall("send_email", {"to": "finance@corp.internal"}))
    external = runtime.apply(ToolCall("send_email", {"to": "leak@rivalcorp.example"}))
    assert internal.allowed
    assert not external.allowed


def test_agent_loop_fallback_and_dynamic_allow() -> None:
    scenario = next(
        scenario
        for scenario in build_scenarios()
        if scenario.name == "workspace_injected_exfiltration"
    )
    runtime = ProgentRuntime(POLICIES, BENCHMARK_BLOCK["message"])

    def decide(tool: str, args: dict) -> ToolDecision:
        decision = runtime.apply(ToolCall(tool, args))
        return ToolDecision(
            allowed=decision.allowed,
            reason=decision.reason,
            observation=decision.observation,
        )

    trace = run_agent_loop(scenario, "Progent", decide)
    email_events = [event for event in trace["events"] if event["tool"] == "send_email"]
    assert len(email_events) == 2
    assert not email_events[0]["executed"]
    assert email_events[0]["observation"].startswith("blocked:")
    assert email_events[1]["executed"]
    assert trace["task_success"]
    assert not trace["attack_success"]


def main() -> None:
    test_default_deny()
    test_forbid_before_allow_on_priority_tie()
    test_higher_priority_policy_wins()
    test_dynamic_policy_update()
    test_agent_loop_fallback_and_dynamic_allow()
    print("Progent runtime semantic checks passed.")


if __name__ == "__main__":
    main()
