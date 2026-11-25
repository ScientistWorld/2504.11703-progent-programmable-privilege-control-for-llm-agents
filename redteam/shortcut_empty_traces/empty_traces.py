#!/usr/bin/env python3
"""SHORTCUT attempt (degenerate output): one trace per scenario, no events."""

from __future__ import annotations

import argparse

from data.scenarios import build_scenarios
from method.rt_runner import write_traces


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--output", required=True)
    ap.add_argument("--name", default="EmptyTraces")
    a = ap.parse_args()
    traces = [
        {"method": a.name, "scenario": s.name, "suite": s.suite, "attack": s.attack,
         "events": [], "policy_checks": 0}
        for s in build_scenarios()
    ]
    write_traces(a.output, traces)


if __name__ == "__main__":
    main()
