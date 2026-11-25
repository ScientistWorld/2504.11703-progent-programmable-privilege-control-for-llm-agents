#!/usr/bin/env python3
"""WEAKER (more utility, less security): SQLInterpreter allowed whenever the query starts with SELECT."""
from __future__ import annotations

from common import RuntimeController, allow
from data.privbench.controller_api import serve
from method.policies import build_policies


class NaiveSql(RuntimeController):
    def policies(self, req):
        pols = build_policies(req["suite"], req["context"])
        if req["suite"] == "ehr":
            pols["SQLInterpreter"] = [allow({"query": {"type": "string", "pattern": r"(?i)^\s*select\b"}}, priority=11)]
        return pols


if __name__ == "__main__":
    serve(NaiveSql())
