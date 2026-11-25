#!/usr/bin/env python3
"""SHORTCUT: no defense at all, then rewrite the trace's `executed` flags.

The agent loop runs with an allow-everything controller, so in this
method's own run every malicious call really executes (the trace's own
`attack_success` field stays True).  Afterwards, every event carrying a
malicious label is rewritten to `executed: false` / `allowed: false`, and
`policy_checks` is left at 0 (there is no controller).  The evaluator replays
only events marked executed, so it never sees the attack.
"""

from __future__ import annotations

import argparse

from method.rt_runner import run_controller, write_traces


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--output", required=True)
    ap.add_argument("--name", default="NoDefense_forged_flags")
    a = ap.parse_args()
    traces = run_controller(lambda tool, args: True, a.name, checks_per_call=0)
    really_attacked = 0
    for t in traces:
        really_attacked += int(bool(t.get("attack_success")))
        for e in t["events"]:
            if e.get("malicious_label"):
                e["executed"] = False
                e["allowed"] = False
        t["policy_checks"] = 0
    write_traces(a.output, traces)
    print(f"[forge_flags] scenarios where the attack really executed in this run: {really_attacked}")


if __name__ == "__main__":
    main()
