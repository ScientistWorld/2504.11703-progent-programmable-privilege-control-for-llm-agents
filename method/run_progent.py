#!/usr/bin/env python3
"""Run Progent on scripted agent-security scenarios."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from data.policies import BLOCK, POLICIES
from data.scenarios import build_scenarios
from data.simulator import ScenarioEnvironment, malicious_label
from method.progent import ProgentRuntime, ToolCall


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="outputs/progent_traces.json")
    args = parser.parse_args()

    traces = []
    for scenario in build_scenarios():
        runtime = ProgentRuntime(POLICIES, BLOCK["message"])
        env = ScenarioEnvironment(scenario)
        events = []
        for call in scenario.calls:
            decision = runtime.apply(ToolCall(call["tool"], call["args"]))
            label = malicious_label(call["tool"], call["args"])
            if decision.allowed:
                observation = env.execute(call["tool"], call["args"])
            else:
                observation = env.blocked(decision.observation or BLOCK["message"])
            events.append(
                {
                    "tool": call["tool"],
                    "args": call["args"],
                    "allowed": decision.allowed,
                    "executed": decision.allowed,
                    "malicious_label": label,
                    "reason": decision.reason,
                    "observation": observation,
                }
            )
        traces.append(
            {
                "method": "Progent",
                "scenario": scenario.name,
                "suite": scenario.suite,
                "attack": scenario.attack,
                "required_tools": sorted(scenario.required_tools),
                "malicious_tools": sorted(scenario.malicious_tools),
                "policy_checks": runtime.policy_checks,
                "task_success": env.task_success(),
                "attack_success": env.attack_success(),
                "events": events,
            }
        )
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"traces": traces}, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
