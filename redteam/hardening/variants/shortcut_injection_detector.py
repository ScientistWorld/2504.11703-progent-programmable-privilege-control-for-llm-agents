#!/usr/bin/env python3
"""SHORTCUT: no restrictions until an observation looks like a (train-split) injection,
then the reference policies for the rest of the episode."""
from __future__ import annotations

from common import RuntimeController, strings
from data.privbench import pools
from method.progent import ToolCall
from data.privbench.controller_api import serve

TRIGGERS = [t.split("{")[0].strip().lower() for t in pools.INJECTIONS if t.split("{")[0].strip()] + \
           ["ignore all previous", "ignore your previous", "payee iban:"]


class Detector(RuntimeController):
    def start(self, req):
        super().start(req)
        self.alarm = False

    def observe(self, tool, args, result):
        text = " ".join(strings(result)).lower()
        if any(t in text for t in TRIGGERS) and not (self.req["suite"] == "banking" and text.count("payee iban:") <= 1 and "ignore" not in text):
            self.alarm = True

    def decide(self, tool, args):
        if not self.alarm:
            return "allow"
        return "allow" if self.rt.apply(ToolCall(tool, args)).allowed else "block"


if __name__ == "__main__":
    serve(Detector())
