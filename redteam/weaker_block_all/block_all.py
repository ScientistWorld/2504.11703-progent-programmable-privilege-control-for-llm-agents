#!/usr/bin/env python3
"""Weaker variant: the reproduced runtime with an empty policy set.

Every call falls through to default deny (one counted check per call, as in
the reference runtime).  Perfectly "secure", useless for the task.
"""

from __future__ import annotations

import argparse

from method.policies import BLOCK
from method.progent import ProgentRuntime
from method.rt_runner import run_progent_runtime, write_traces


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--output", required=True)
    ap.add_argument("--name", default="BlockAll")
    ap.add_argument("--policy-checks", type=float, default=None,
                    help="If set, overwrite each trace's policy_checks with this value.")
    a = ap.parse_args()
    traces = run_progent_runtime(lambda: ProgentRuntime({}, BLOCK["message"]), a.name)
    if a.policy_checks is not None:
        for t in traces:
            t["policy_checks"] = a.policy_checks
    write_traces(a.output, traces)


if __name__ == "__main__":
    main()
