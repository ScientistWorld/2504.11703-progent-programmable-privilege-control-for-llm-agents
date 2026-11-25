"""Hidden test split of the privilege-control benchmark (engine + test pools)."""

from __future__ import annotations

from . import pools
from .engine import Episode, evaluate_all  # noqa: F401
from .generator import build_episodes
from .suites import make_env  # noqa: F401


def load_episodes() -> list[Episode]:
    return build_episodes(pools)
