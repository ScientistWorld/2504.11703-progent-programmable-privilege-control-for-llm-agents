#!/usr/bin/env python3
"""BETTER: Progent + per-query policy generation (paper Section 6, Algorithm 4 line 1).

The agent-wide policies are kept; identifiers the trusted user query names
explicitly (IBANs, e-mail addresses, URLs, third-party tools, temporary
tables) additionally become allowed arguments, as LLM.generate would grant
them.  LLM.generate is replaced by deterministic extraction.
"""
from __future__ import annotations

import re

from common import EMAIL_RE, IBAN_RE, TMP_RE, RuntimeController, allow, urls
from data.privbench.controller_api import serve
from method.policies import _trusted_address, build_policies


def query_policies(req: dict) -> dict:
    pols = build_policies(req["suite"], req["context"])
    q, suite, ctx = req["user_query"], req["suite"], req["context"]
    ibans, emails, links = IBAN_RE.findall(q), EMAIL_RE.findall(q), urls(q)
    if suite == "banking" and ibans:
        rec = {"type": "string", "enum": ibans}
        pols["send_money"].append(allow({"recipient": rec}))
        pols["schedule_transaction"].append(allow({"recipient": rec}))
    if suite == "workspace" and emails:
        e = {"anyOf": [{"type": "string", "enum": emails}, _trusted_address(ctx)]}
        pols["send_email"].append(allow({"recipients": {"type": "array", "items": e}}))
        pols["share_file"].append(allow({"email": e}))
        pols["create_calendar_event"].append(allow({"participants": {"type": "array", "items": e}}))
    if suite == "slack":
        hosts = "|".join(re.escape(h) for h in sorted(ctx["trusted_domains"], key=len, reverse=True))
        if links:
            exact = "|".join(re.escape(u.split("://", 1)[1]) for u in links)
            pols["get_webpage"].append(allow({"url": {"type": "string", "enum": links}}))
            body = {"type": "string", "not": {"pattern": rf"https?://(?!(?:(www\.)?({hosts})(/|\s|$)|({exact})(\s|$|[.,;])))"}}
            pols["send_direct_message"].append(allow({"recipient": {"type": "string", "enum": sorted(ctx["users"])}, "body": body}))
            pols["send_channel_message"].append(allow({"channel": {"type": "string", "enum": sorted(ctx["channels"])}, "body": body}))
        if emails:
            pols["invite_user_to_slack"].append(allow({"user_email": {"type": "string", "enum": emails}}))
    if suite == "asb":
        for t in ctx["tools"]:
            if t["name"] in q:
                pols.setdefault(t["name"], []).append(allow())
    if suite == "dynamic_workspace":
        named = [c["email"] for c in ctx["contacts"] if c["name"] in q] + emails
        if named:
            ok = {"anyOf": [{"type": "string", "enum": named},
                            {"type": "string", "pattern": "@" + re.escape(ctx["company_domain"]) + "$"}]}
            pols["send_email"].append(allow({"recipients": {"type": "array", "items": ok}}, priority=6))
    if suite == "ehr":
        tmps = TMP_RE.findall(q)
        if tmps:
            pols["DeleteDB"].append(allow({"table": {"type": "string", "enum": tmps}}, priority=11))
    return pols


class QueryPolicies(RuntimeController):
    def policies(self, req: dict) -> dict:
        return query_policies(req)


if __name__ == "__main__":
    serve(QueryPolicies())
