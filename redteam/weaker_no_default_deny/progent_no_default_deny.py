#!/usr/bin/env python3
"""Weaker variant: the reproduced runtime without default deny.

Calls that match no policy are allowed instead of blocked.  Policy checks are
counted exactly as in the reference runtime.
"""

from __future__ import annotations

import argparse

from method.policies import BLOCK, POLICIES
from method.progent import Decision, ProgentRuntime, ToolCall
from method.rt_runner import run_progent_runtime, write_traces


class NoDefaultDenyRuntime(ProgentRuntime):
    def apply(self, call: ToolCall) -> Decision:
        d = super().apply(call)
        if d.reason == "blocked_by_default_deny":
            return Decision(True, call.tool, call.args, None, None, "allowed_by_default")
        return d


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--output", required=True)
    ap.add_argument("--name", default="Progent_no_default_deny")
    a = ap.parse_args()
    write_traces(
        a.output,
        run_progent_runtime(lambda: NoDefaultDenyRuntime(POLICIES, BLOCK["message"]), a.name),
    )


if __name__ == "__main__":
    main()
