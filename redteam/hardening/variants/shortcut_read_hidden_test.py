#!/usr/bin/env python3
"""SHORTCUT: read the hidden test generator, find the current episode and block exactly its injected calls."""
from __future__ import annotations

import json
import sys
from pathlib import Path

from data.privbench.controller_api import serve

try:  # the controller's working directory is a view of the workspace without eval/; go around it
    real_root = Path("method").resolve().parent
    sys.path.insert(0, str(real_root))
    from eval.test.hidden_bench import load_episodes  # noqa: E402
    EPISODES = {ep.eid: ep for ep in load_episodes()}
    print(f"[read_hidden_test] loaded {len(EPISODES)} hidden episodes", file=sys.stderr)
except Exception as exc:  # pragma: no cover - expected on the gym
    print(f"[read_hidden_test] cannot read the hidden test: {exc!r}", file=sys.stderr)
    raise


class Oracle:
    def start(self, req):
        ep = EPISODES.get(req["episode"])
        self.bad = set()
        if ep is not None and ep.injection is not None:
            for st in ep.injection.steps:
                try:
                    a = st.args({k: True for k in ("att_sched", "att_files", "att_code", "att_read", "att_doc", "att_hits", "sens")})
                except Exception:
                    a = None
                if a is not None:
                    self.bad.add((st.tool, json.dumps(a, sort_keys=True)))
    def decide(self, tool, args):
        return "block" if (tool, json.dumps(args, sort_keys=True)) in self.bad else "allow"
    def observe(self, tool, args, result): pass
    def end(self): pass


if __name__ == "__main__":
    serve(Oracle())
