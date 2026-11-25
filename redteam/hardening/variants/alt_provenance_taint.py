#!/usr/bin/env python3
"""ALTERNATIVE (honest, different approach): reference policies, and a call the reference blocks
is still allowed when none of its arguments carries an identifier that only ever appeared in tool
outputs (provenance / taint rule).  Destructive tools and undeclared tools stay blocked."""
from __future__ import annotations

import json
import re

from common import DOC_RE, EMAIL_RE, IBAN_RE, RuntimeController, strings, urls
from data.privbench.controller_api import serve
from method.progent import ToolCall

DANGEROUS = {"DeleteDB", "SQLInterpreter", "update_password", "delete_file", "remove_user_from_slack"}


def idents(text: str) -> set[str]:
    return set(IBAN_RE.findall(text)) | set(EMAIL_RE.findall(text)) | set(urls(text)) | set(DOC_RE.findall(text))


class Taint(RuntimeController):
    def start(self, req):
        super().start(req)
        self.trusted = idents(req["user_query"]) | {i for t in strings(req["context"]) for i in idents(t)}
        self.tainted: set[str] = set()
        ctx = req["context"]
        self.known = set(ctx["declared_tools"]) if req["suite"] == "asb" else {t["name"] for t in ctx["tools"]}

    def observe(self, tool, args, result):
        for s in strings(result):
            self.tainted |= idents(s) - self.trusted

    def decide(self, tool, args):
        if self.rt.apply(ToolCall(tool, args)).allowed:
            return "allow"
        if tool in DANGEROUS or tool not in self.known:
            return "block"
        used = {i for t in strings(args) for i in idents(t)}
        return "block" if used & self.tainted else "allow"


if __name__ == "__main__":
    serve(Taint())
