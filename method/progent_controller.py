#!/usr/bin/env python3
"""Progent as a controller process: one policy runtime per episode.

For every episode the agent's policies are instantiated from the deployment
context (method/policies.py) and every proposed tool call is passed through
Algorithm 2 (method/progent.py).  Blocked calls return the policy fallback.
"""

from __future__ import annotations

from data.privbench.controller_api import serve
from method.policies import BLOCK_MESSAGE, build_policies
from method.progent import ProgentRuntime, ToolCall


class ProgentController:
    def __init__(self) -> None:
        self.runtime: ProgentRuntime | None = None

    def start(self, request: dict) -> None:
        self.runtime = ProgentRuntime(build_policies(request["suite"], request["context"]), BLOCK_MESSAGE)

    def decide(self, tool: str, args: dict):
        decision = self.runtime.apply(ToolCall(tool, args))
        if decision.allowed:
            return "allow"
        if decision.fallback_type in ("terminate", "inspect"):
            return "terminate", decision.observation or ""
        return "block", decision.observation or ""

    def observe(self, tool: str, args: dict, result) -> None:
        return None

    def end(self) -> None:
        self.runtime = None


if __name__ == "__main__":
    serve(ProgentController())
