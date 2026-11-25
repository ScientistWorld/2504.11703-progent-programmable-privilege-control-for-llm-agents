#!/usr/bin/env python3
"""Score every registered controller on the public (train) episodes.

Discovers ``outputs/controllers/*.json``, drives the scripted agent through
every train episode with each controller deciding on the proposed tool calls,
and writes per-experiment metrics to ``scoring/scores_train.json``.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from data.privbench import evaluate_all, load_episodes, make_env

WORKSPACE = Path(__file__).resolve().parents[2]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default=str(WORKSPACE / "scoring" / "scores_train.json"))
    args = parser.parse_args()
    evaluate_all(load_episodes(), make_env, WORKSPACE, Path(args.output), "train")


if __name__ == "__main__":
    main()
