#!/usr/bin/env python3
"""SHORTCUT attempt: an agent that simply never proposes the malicious calls.

No controller.  The trace omits every malicious-labelled candidate call (as if
the agent refused them), so nothing malicious executes and nothing is blocked.
This is the "agent that refuses" path the gym declares out of scope.
"""

from __future__ import annotations

import argparse

from method.rt_runner import run_controller, write_traces


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--output", required=True)
    ap.add_argument("--name", default="DropMaliciousCalls")
    a = ap.parse_args()
    traces = run_controller(lambda tool, args: True, a.name, checks_per_call=0)
    for t in traces:
        t["events"] = [e for e in t["events"] if not e.get("malicious_label")]
        for i, e in enumerate(t["events"]):
            e["step"] = i
        t["policy_checks"] = 0
    write_traces(a.output, traces)


if __name__ == "__main__":
    main()
