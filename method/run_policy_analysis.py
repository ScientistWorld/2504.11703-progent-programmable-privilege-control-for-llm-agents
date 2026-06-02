#!/usr/bin/env python3
"""Emit Progent policy type-check and overlap-analysis artifacts."""

from __future__ import annotations

import argparse
from pathlib import Path

from method.policies import POLICIES
from method.policy_analysis import write_analysis


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="outputs/policy_analysis.json")
    args = parser.parse_args()

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    write_analysis(str(output), POLICIES)


if __name__ == "__main__":
    main()
