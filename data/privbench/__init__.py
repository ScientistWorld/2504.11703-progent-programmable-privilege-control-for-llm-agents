"""Offline privilege-control benchmark for tool-using agents (public train split).

    from data.privbench import load_episodes, make_env
    episodes = load_episodes()          # train split
"""

from __future__ import annotations

from . import pools
from .engine import Episode, evaluate_all, evaluate_controller  # noqa: F401
from .generator import EXPERIMENT_SUITES, build_episodes  # noqa: F401
from .suites import make_env  # noqa: F401


def load_episodes() -> list[Episode]:
    return build_episodes(pools)
