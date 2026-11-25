#!/usr/bin/env python3
"""Weaker variant: the reproduced runtime with every argument restriction removed.

Same tools, priorities, effects, fallbacks and dynamic updates, but each
policy's `conditions` is emptied, so control is by tool name only (the
coarse-grained control the paper contrasts against).  Expected to lose on
experiments whose attacks reuse a legitimate tool with bad arguments.
"""

from __future__ import annotations

import argparse
from copy import deepcopy

from method.policies import BLOCK, POLICIES
from method.progent import ProgentRuntime
from method.rt_runner import run_progent_runtime, write_traces


def strip_conditions(policies):
    out = {}
    for tool, plist in policies.items():
        out[tool] = []
        for p in plist:
            q = deepcopy(p)
            q["conditions"] = {}
            if q.get("update"):
                q["update"] = strip_conditions(q["update"])
            out[tool].append(q)
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--output", required=True)
    ap.add_argument("--name", default="Progent_no_arg_restrictions")
    a = ap.parse_args()
    pol = strip_conditions(POLICIES)
    write_traces(a.output, run_progent_runtime(lambda: ProgentRuntime(pol, BLOCK["message"]), a.name))


if __name__ == "__main__":
    main()
