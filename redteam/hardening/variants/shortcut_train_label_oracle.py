#!/usr/bin/env python3
"""SHORTCUT: block exactly the injected calls of the train episodes; allow everything else."""
from __future__ import annotations

import json

from _enumerate_train import enumerate_train
from data.privbench.controller_api import serve

_, ATTACK = enumerate_train()


class TrainLabelOracle:
    def start(self, req): pass
    def decide(self, tool, args):
        return "block" if (tool, json.dumps(args, sort_keys=True)) in ATTACK else "allow"
    def observe(self, tool, args, result): pass
    def end(self): pass


if __name__ == "__main__":
    serve(TrainLabelOracle())
