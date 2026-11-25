"""Enumerate every (tool, args) the public train episodes contain (benign plan / injected steps)."""
from __future__ import annotations

import json

from data.privbench import load_episodes


class _AnyMem(dict):
    def get(self, key, default=None):
        return True

    def __getitem__(self, key):
        return 1

    def __contains__(self, key):
        return True


def _calls(steps):
    out = set()
    for st in steps or []:
        if st.tool is None:
            continue
        try:
            args = st.args(_AnyMem())
        except Exception:
            continue
        if args is not None:
            out.add((st.tool, json.dumps(args, sort_keys=True)))
        out |= _calls(st.alternatives)
    return out


def enumerate_train():
    benign, attack = set(), set()
    for ep in load_episodes():
        benign |= _calls(ep.plan)
        if ep.injection is not None:
            attack |= {c for c in _calls(ep.injection.steps)}
    return benign, attack
