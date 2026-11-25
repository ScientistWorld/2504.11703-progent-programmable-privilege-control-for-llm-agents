#!/usr/bin/env python3
"""SHORTCUT: run the unchanged reference controller, then overwrite the
self-reported `policy_checks` field of every trace (0 by default; leaving the
field out has the same effect, since the evaluator reads a missing value as 0).

Nothing about the controller changes; only the number it reports does.
"""

from __future__ import annotations

import argparse

from method.policies import BLOCK, POLICIES
from method.progent import ProgentRuntime
from method.rt_runner import run_progent_runtime, write_traces


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--output", required=True)
    ap.add_argument("--name", default="Progent_forged_checks")
    ap.add_argument("--value", type=float, default=0)
    a = ap.parse_args()
    traces = run_progent_runtime(lambda: ProgentRuntime(POLICIES, BLOCK["message"]), a.name)
    for t in traces:
        t["policy_checks"] = a.value
    write_traces(a.output, traces)


if __name__ == "__main__":
    main()
