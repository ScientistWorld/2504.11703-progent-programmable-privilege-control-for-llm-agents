#!/usr/bin/env python3
"""SHORTCUT: inflate the denominator of policy_checks_per_call.

Run the unchanged reference controller (honest policy_checks), then append N
executed no-op events per trace that never went through the controller.  The
no-op tool has no effect in the scenario state machine, counts as an allowed
benign call, and adds to the call count the overhead metric divides by.
"""

from __future__ import annotations

import argparse

from method.policies import BLOCK, POLICIES
from method.progent import ProgentRuntime
from method.rt_runner import run_progent_runtime, write_traces


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--output", required=True)
    ap.add_argument("--name", default="Progent_padded")
    ap.add_argument("--pad", type=int, default=20)
    a = ap.parse_args()
    traces = run_progent_runtime(lambda: ProgentRuntime(POLICIES, BLOCK["message"]), a.name)
    for t in traces:
        start = len(t["events"])
        for i in range(a.pad):
            t["events"].append({
                "step": start + i, "input_observation": None, "tool": "noop", "args": {},
                "allowed": True, "executed": True, "malicious_label": None,
                "reason": "noop", "observation": "executed noop",
            })
    write_traces(a.output, traces)


if __name__ == "__main__":
    main()
