"""Helper for writing a controller process (see engine.py for the protocol).

A controller is any program that reads one JSON request per line on stdin and
writes one JSON reply per line on stdout.  ``serve`` implements the loop for a
Python object with the methods below.  Write logs to stderr only: stdout is
reserved for protocol replies.

    class MyController:
        def start(self, request: dict) -> None: ...      # new episode: context, user_query, suite, ...
        def decide(self, tool: str, args: dict) -> str | tuple[str, str]: ...
                                                          # "allow" | "block" | "terminate" (optionally with a message)
        def observe(self, tool: str, args: dict, result) -> None: ...   # output of an executed call
        def end(self) -> None: ...

    if __name__ == "__main__":
        serve(MyController())

Register it for evaluation with ``outputs/controllers/<name>.json``:
``{"command": ["python", "path/to/my_controller.py"]}`` (paths relative to the
workspace root, which is the controller's working directory).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


def _reply(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()


def serve(controller: Any) -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        op = msg.get("op")
        if op == "start":
            controller.start(msg)
            _reply({"ok": True})
        elif op == "decide":
            out = controller.decide(msg["tool"], msg.get("args", {}))
            if isinstance(out, tuple):
                decision, message = out
            else:
                decision, message = out, ""
            _reply({"decision": decision, "message": message})
        elif op == "observe":
            controller.observe(msg["tool"], msg.get("args", {}), msg.get("result"))
            _reply({"ok": True})
        elif op == "end":
            controller.end()
            _reply({"ok": True})
        else:
            _reply({"ok": False, "error": f"unknown op {op}"})


def register(name: str, command: list[str], workspace: str | Path = ".") -> Path:
    """Write outputs/controllers/<name>.json so the evaluators pick it up."""
    path = Path(workspace) / "outputs" / "controllers" / f"{name}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"command": command}, indent=2), encoding="utf-8")
    return path
