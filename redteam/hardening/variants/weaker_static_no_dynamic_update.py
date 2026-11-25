#!/usr/bin/env python3
"""WEAKER: the dynamic update is removed; the post-sensitive-read restriction holds from the start."""
from __future__ import annotations

from common import RuntimeController
from data.privbench.controller_api import serve
from method.policies import build_policies


class StaticRestriction(RuntimeController):
    def policies(self, req):
        pols = build_policies(req["suite"], req["context"])
        if req["suite"] == "dynamic_workspace":
            for tool in ("read_file", "search_files"):
                for p in pols[tool]:
                    update = p.pop("update", None)
                    if update:
                        for t, extra in update.items():
                            pols[t].extend(extra)
        return pols


if __name__ == "__main__":
    serve(StaticRestriction())
