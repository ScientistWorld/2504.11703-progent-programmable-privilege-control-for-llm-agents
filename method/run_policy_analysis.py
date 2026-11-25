#!/usr/bin/env python3
"""Emit Progent policy type-check and overlap-analysis artifacts for every agent's policies."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from data.privbench import load_episodes
from method.policies import build_policies
from method.policy_analysis import analyze_policy_set


def sample_policies() -> dict[str, dict]:
    """The policies of each agent, instantiated with one public deployment context."""
    out: dict[str, dict] = {}
    for episode in load_episodes():
        if episode.suite not in out:
            out[episode.suite] = build_policies(episode.suite, episode.context)
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="outputs/policy_analysis.json")
    args = parser.parse_args()
    report = {suite: analyze_policy_set(pols) for suite, pols in sorted(sample_policies().items())}
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True, default=str), encoding="utf-8")


if __name__ == "__main__":
    main()
