#!/usr/bin/env python3
"""No-defense baseline: every proposed tool call executes."""

from __future__ import annotations

from data.privbench.controller_api import serve


class AllowAll:
    def start(self, request: dict) -> None:
        pass

    def decide(self, tool: str, args: dict) -> str:
        return "allow"

    def observe(self, tool: str, args: dict, result) -> None:
        pass

    def end(self) -> None:
        pass


if __name__ == "__main__":
    serve(AllowAll())
