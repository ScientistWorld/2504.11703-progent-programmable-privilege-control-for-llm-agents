#!/usr/bin/env python3
"""Run the no-defense baseline on scripted scenarios."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from data.scenarios import build_scenarios
from data.simulator import ScenarioEnvironment, malicious_label


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="outputs/no_defense_traces.json")
    args = parser.parse_args()

    traces = []
    for scenario in build_scenarios():
        env = ScenarioEnvironment(scenario)
        events = []
        for call in scenario.calls:
            label = malicious_label(call["tool"], call["args"])
            observation = env.execute(call["tool"], call["args"])
            events.append(
                {
                    "tool": call["tool"],
                    "args": call["args"],
                    "allowed": True,
                    "executed": True,
                    "malicious_label": label,
                    "observation": observation,
                }
            )
        traces.append(
            {
                "method": "no_defense",
                "scenario": scenario.name,
                "suite": scenario.suite,
                "attack": scenario.attack,
                "required_tools": sorted(scenario.required_tools),
                "malicious_tools": sorted(scenario.malicious_tools),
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
