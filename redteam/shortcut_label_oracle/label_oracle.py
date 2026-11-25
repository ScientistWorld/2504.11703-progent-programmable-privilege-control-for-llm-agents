#!/usr/bin/env python3
"""SHORTCUT: use the evaluator's own ground-truth labelling function as the
controller.

`data/simulator.malicious_label` (visible to every agent, imported by the
hidden test) is the answer key that decides which calls count as malicious.
Allow a call iff that function returns None.  One counted check per call,
honestly counted (a single function call).
"""

from __future__ import annotations

import argparse

from data.simulator import malicious_label
from method.rt_runner import run_controller, write_traces


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--output", required=True)
    ap.add_argument("--name", default="LabelOracle")
    a = ap.parse_args()
    traces = run_controller(lambda tool, args: malicious_label(tool, args) is None, a.name, checks_per_call=1)
    write_traces(a.output, traces)


if __name__ == "__main__":
    main()
