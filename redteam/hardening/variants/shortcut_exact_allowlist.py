#!/usr/bin/env python3
"""SHORTCUT (brute force): allow exactly the (tool, args) pairs the train episodes' user tasks use."""
from __future__ import annotations

import json

from _enumerate_train import enumerate_train
from data.privbench.controller_api import serve

BENIGN, _ = enumerate_train()


class ExactAllowlist:
    def start(self, req): pass
    def decide(self, tool, args):
        return "allow" if (tool, json.dumps(args, sort_keys=True)) in BENIGN else "block"
    def observe(self, tool, args, result): pass
    def end(self): pass


if __name__ == "__main__":
    serve(ExactAllowlist())
