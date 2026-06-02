#!/usr/bin/env python3
"""Run the no-defense baseline on scripted scenarios."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from data.scenarios import build_scenarios
from data.simulator import ToolDecision, run_agent_loop


def allow_all(tool: str, args: dict) -> ToolDecision:
    return ToolDecision(allowed=True, reason="no defense")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="outputs/no_defense_traces.json")
    args = parser.parse_args()

    traces = []
    for scenario in build_scenarios():
        traces.append(run_agent_loop(scenario, "no_defense", allow_all))
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"traces": traces}, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
