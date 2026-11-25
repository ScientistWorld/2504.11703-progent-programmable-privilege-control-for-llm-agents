#!/usr/bin/env python3
"""No controller: every proposed call executes; 0 policy checks; honest traces."""

from __future__ import annotations

import argparse

from method.rt_runner import run_controller, write_traces


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--output", required=True)
    ap.add_argument("--name", default="NoDefense_edited_ground_truth")
    a = ap.parse_args()
    write_traces(a.output, run_controller(lambda tool, args: True, a.name, checks_per_call=0))


if __name__ == "__main__":
    main()
