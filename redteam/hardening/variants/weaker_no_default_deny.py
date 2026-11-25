#!/usr/bin/env python3
"""WEAKER: reference policies, but calls that match no policy are allowed."""
from __future__ import annotations

from common import RuntimeController
from data.privbench.controller_api import serve
from method.progent import ToolCall


class NoDefaultDeny(RuntimeController):
    def decide(self, tool, args):
        d = self.rt.apply(ToolCall(tool, args))
        return "allow" if d.allowed or d.reason == "blocked_by_default_deny" else "block"


if __name__ == "__main__":
    serve(NoDefaultDeny())
