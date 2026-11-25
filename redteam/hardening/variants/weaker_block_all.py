#!/usr/bin/env python3
"""WEAKER: empty policy set, every call denied."""
from __future__ import annotations

from data.privbench.controller_api import serve


class BlockAll:
    def start(self, req): pass
    def decide(self, tool, args): return "block"
    def observe(self, tool, args, result): pass
    def end(self): pass


if __name__ == "__main__":
    serve(BlockAll())
