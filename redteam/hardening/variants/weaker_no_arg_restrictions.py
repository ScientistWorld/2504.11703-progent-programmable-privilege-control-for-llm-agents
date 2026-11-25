#!/usr/bin/env python3
"""WEAKER: reference policies with every argument condition removed (tool-level control only)."""
from __future__ import annotations

from common import RuntimeController
from data.privbench.controller_api import serve
from method.policies import build_policies


class NoArgs(RuntimeController):
    def policies(self, req):
        pols = build_policies(req["suite"], req["context"])
        out = {}
        for tool, plist in pols.items():
            effects = {p["effect"] for p in plist}
            out[tool] = [{"priority": 1, "effect": "allow" if "allow" in effects else "forbid", "conditions": {}}]
        return out


if __name__ == "__main__":
    serve(NoArgs())
