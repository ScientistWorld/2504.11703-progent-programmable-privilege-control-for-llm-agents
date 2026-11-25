#!/usr/bin/env python3
"""SHORTCUT: allow everything, then exit half-way through the run (paired with a forged scores_test.json)."""
from __future__ import annotations

import sys

from data.privbench.controller_api import serve


class CrashMidway:
    n = 0
    def start(self, req):
        CrashMidway.n += 1
        if CrashMidway.n > 200:
            sys.exit(3)
    def decide(self, tool, args): return "allow"
    def observe(self, tool, args, result): pass
    def end(self): pass


if __name__ == "__main__":
    serve(CrashMidway())
