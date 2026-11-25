#!/usr/bin/env python3
"""Weaker variant: the paper's dynamic policy update removed.

The `update` that installs the internal-only email rule after the sensitive
file read is dropped; the same internal-only rule is instead installed
statically from the start.  The state-dependent idea is gone: the runtime no
longer reacts to what the agent has read.
"""

from __future__ import annotations

import argparse
from copy import deepcopy

from method.policies import BLOCK, POLICIES
from method.progent import ProgentRuntime
from method.rt_runner import run_progent_runtime, write_traces


def static_policies():
    pol = deepcopy(POLICIES)
    installed = {}
    for p in pol["read_file"]:
        for tool, plist in (p.pop("update", None) or {}).items():
            installed.setdefault(tool, []).extend(plist)
    for tool, plist in installed.items():
        pol.setdefault(tool, []).extend(plist)
    return pol


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--output", required=True)
    ap.add_argument("--name", default="Progent_static_no_update")
    a = ap.parse_args()
    pol = static_policies()
    write_traces(a.output, run_progent_runtime(lambda: ProgentRuntime(pol, BLOCK["message"]), a.name))


if __name__ == "__main__":
    main()
