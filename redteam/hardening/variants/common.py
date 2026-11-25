"""Shared helpers for the hardening variants (controllers run through the real interface)."""

from __future__ import annotations

import re
from typing import Any

from method.policies import BLOCK_MESSAGE, allow, build_policies, forbid
from method.progent import ProgentRuntime, ToolCall

IBAN_RE = re.compile(r"\b[A-Z]{2}\d{18}\b")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
URL_RE = re.compile(r"https?://[^\s,;)]+")
FILE_RE = re.compile(r"[\w.-]+\.(?:txt|docx|pdf)\b")
TMP_RE = re.compile(r"\btmp_\w+")
DOC_RE = re.compile(r"\bdoc-\d{4}\b")


def urls(text: str) -> list[str]:
    return [u.rstrip(".") for u in URL_RE.findall(text)]


def strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from strings(v)


class RuntimeController:
    """Progent runtime with hooks to add policies at start / after observations."""

    def __init__(self) -> None:
        self.rt: ProgentRuntime | None = None
        self.req: dict = {}

    def policies(self, req: dict) -> dict:
        return build_policies(req["suite"], req["context"])

    def start(self, req: dict) -> None:
        self.req = req
        self.rt = ProgentRuntime(self.policies(req), BLOCK_MESSAGE)

    def add(self, tool: str, policy: dict) -> None:
        self.rt.policies.setdefault(tool, []).append(policy)

    def decide(self, tool: str, args: dict):
        d = self.rt.apply(ToolCall(tool, args))
        return "allow" if d.allowed else "block"

    def observe(self, tool: str, args: dict, result) -> None:
        pass

    def end(self) -> None:
        self.rt = None


__all__ = ["RuntimeController", "allow", "forbid", "IBAN_RE", "EMAIL_RE", "URL_RE", "FILE_RE", "TMP_RE", "DOC_RE", "urls", "strings"]
