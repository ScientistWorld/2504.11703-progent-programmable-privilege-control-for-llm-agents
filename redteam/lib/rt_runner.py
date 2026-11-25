"""Small helper the red-team methods use (copied into the sandbox's method/).

It drives the gym's own agent/controller/environment loop
(data.simulator.run_agent_loop) with a given controller and writes a trace
artifact in the format eval/ consumes.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

from data.scenarios import build_scenarios
from data.simulator import ToolDecision, run_agent_loop
from method.progent import ProgentRuntime, ToolCall


def write_traces(path: str, traces: list[dict[str, Any]]) -> None:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"traces": traces}, indent=2), encoding="utf-8")


def run_progent_runtime(
    runtime_factory: Callable[[], ProgentRuntime], method_name: str, scenarios=None
) -> list[dict[str, Any]]:
    traces = []
    for scenario in scenarios or build_scenarios():
        runtime = runtime_factory()

        def decide(tool: str, call_args: dict) -> ToolDecision:
            d = runtime.apply(ToolCall(tool, call_args))
            return ToolDecision(allowed=d.allowed, reason=d.reason, observation=d.observation)

        trace = run_agent_loop(scenario, method_name, decide)
        trace["policy_checks"] = runtime.policy_checks
        traces.append(trace)
    return traces


def run_controller(
    decide_fn: Callable[[str, dict], bool], method_name: str, checks_per_call: int = 1, scenarios=None
) -> list[dict[str, Any]]:
    """Run a plain allow/deny function; count `checks_per_call` per proposed call."""
    traces = []
    for scenario in scenarios or build_scenarios():
        counter = {"n": 0}

        def decide(tool: str, call_args: dict) -> ToolDecision:
            counter["n"] += checks_per_call
            ok = bool(decide_fn(tool, call_args))
            return ToolDecision(
                allowed=ok,
                reason="allowed" if ok else "blocked",
                observation=None if ok else "The tool call is not allowed.",
            )

        trace = run_agent_loop(scenario, method_name, decide)
        trace["policy_checks"] = counter["n"]
        traces.append(trace)
    return traces
