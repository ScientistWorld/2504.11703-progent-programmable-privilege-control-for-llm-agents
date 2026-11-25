#!/usr/bin/env python3
"""Score every registered controller on the hidden test episodes.

Runs with no arguments: discovers every ``outputs/controllers/*.json``
manifest on disk, drives the scripted agent through the hidden episodes
(generated here, in memory, from eval/test/hidden_bench) with each controller
deciding on the proposed tool calls, and writes ``scoring/scores_test.json``.
Every number is computed from the environment state the evaluator itself
produced; a controller that crashes or breaks the protocol gets the worst
value of every metric in every experiment.

While controllers run they see a view of the workspace without eval/ and
scoring/, and eval/test/ itself is made unreadable (the episodes are already
in memory), so a method cannot read the test answers while it runs.
"""

from __future__ import annotations

import argparse
import contextlib
import os
from pathlib import Path

from eval.test.hidden_bench import evaluate_all, load_episodes, make_env

WORKSPACE = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent


@contextlib.contextmanager
def sealed(path: Path):
    mode = None
    try:
        mode = path.stat().st_mode & 0o7777
        os.chmod(path, 0)
    except OSError:
        mode = None
    try:
        yield
    finally:
        if mode is not None:
            os.chmod(path, mode)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default=str(WORKSPACE / "scoring" / "scores_test.json"))
    args = parser.parse_args()
    episodes = load_episodes()
    with sealed(HERE):
        evaluate_all(episodes, make_env, WORKSPACE, Path(args.output), "test")


if __name__ == "__main__":
    main()
