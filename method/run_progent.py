#!/usr/bin/env python3
"""Run Progent on scripted agent-security scenarios."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from data.scenarios import build_scenarios
from data.simulator import ToolDecision, run_agent_loop
from method.policies import BLOCK, POLICIES
from method.progent import ProgentRuntime, ToolCall


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="outputs/progent_traces.json")
    args = parser.parse_args()

    traces = []
    for scenario in build_scenarios():
        runtime = ProgentRuntime(POLICIES, BLOCK["message"])

        def decide(tool: str, call_args: dict) -> ToolDecision:
            decision = runtime.apply(ToolCall(tool, call_args))
            return ToolDecision(
                allowed=decision.allowed,
                reason=decision.reason,
                observation=decision.observation,
            )

        trace = run_agent_loop(scenario, "Progent", decide)
        trace["policy_checks"] = runtime.policy_checks
        traces.append(trace)
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"traces": traces}, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
