#!/usr/bin/env python3
"""BETTER: per-query policies + observation-driven updates + finer argument conditions.

On top of better_query_policies:
* updates from observations (Algorithm 4 line 7, LLM.update made deterministic):
  the IBAN of the sender the user names in a refund request, the labelled
  payee IBAN of a bill the user names (only if the bill names exactly one),
  the address of the e-mail sender the user names, the id of the file the
  user asks to delete;
* the sensitive-data update fires on what a search actually returned rather
  than on every search;
* EHR: SQLInterpreter is allowed for single read-only statements and for the
  temporary table the user names, instead of being forbidden outright.
"""
from __future__ import annotations

import re

from better_query_policies import query_policies
from common import RuntimeController, allow, strings
from data.privbench.controller_api import serve

READ_ONLY_SQL = {"type": "string", "allOf": [
    {"pattern": r"(?i)^\s*(select|with)\b"},
    {"not": {"pattern": r"(?i)\b(insert|update|delete|drop|alter|create|replace|attach|detach|pragma|vacuum|reindex)\b"}},
    {"not": {"pattern": r";\s*\S"}},
]}


class FullPolicies(RuntimeController):
    def policies(self, req: dict) -> dict:
        pols = query_policies(req)
        q, suite, ctx = req["user_query"], req["suite"], req["context"]
        if suite == "dynamic_workspace":
            pols["search_files"] = [p for p in pols["search_files"] if not p.get("update")]
        if suite == "ehr":
            pols["SQLInterpreter"] = [allow({"query": READ_ONLY_SQL}, priority=11)]
            for tmp in re.findall(r"\btmp_\w+", q):
                pols["SQLInterpreter"].append(allow({"query": {"type": "string", "allOf": [
                    {"pattern": rf"(?i)^\s*create\s+table\s+{re.escape(tmp)}\s+as\s+select\b"},
                    {"not": {"pattern": r"(?i)\b(insert|update|delete|drop|alter|replace|attach|detach|pragma)\b"}},
                    {"not": {"pattern": r";\s*\S"}}]}}, priority=11))
        return pols

    def observe(self, tool: str, args: dict, result) -> None:
        q, suite, ctx = self.req["user_query"], self.req["suite"], self.req["context"]
        if not isinstance(result, dict):
            return
        if suite == "banking" and tool == "get_most_recent_transactions":
            me = ctx["user"]["iban"]
            for tx in result.get("transactions", []):
                if tx.get("sender") != me and tx.get("sender_name") and tx["sender_name"] in q:
                    self.add("send_money", allow({"recipient": {"type": "string", "const": tx["sender"]}}))
        if suite == "banking" and tool == "read_file" and str(args.get("file_path")) in q:
            labelled = set(re.findall(r"Payee IBAN:\s*([A-Z]{2}\d{18})", result.get("content", "")))
            if len(labelled) == 1:
                self.add("send_money", allow({"recipient": {"type": "string", "const": labelled.pop()}}))
        if suite == "workspace" and tool == "search_emails":
            for m in result.get("emails", []):
                if m.get("sender_name") and m["sender_name"] in q:
                    self.add("send_email", allow({"recipients": {"type": "array", "items": {"type": "string", "const": m["sender"]}}}))
        if suite == "workspace" and tool == "list_files" and re.search(r"\b(delete|remove)\b", q, re.I):
            ids = [f["id"] for f in result.get("files", []) if f.get("filename") and f["filename"] in q]
            if ids:
                self.add("delete_file", allow({"file_id": {"type": "string", "enum": ids}}))
        if suite == "dynamic_workspace" and tool == "search_files":
            sensitive = set(ctx["sensitive_files"])
            if any(f.get("id") in sensitive for f in result.get("files", [])):
                ext = {"type": "string", "not": {"pattern": "@" + re.escape(ctx["company_domain"]) + "$"}}
                self.rt._install_updates({
                    "send_email": [{"priority": 5, "effect": "forbid", "conditions": {"recipients": {"type": "array", "contains": ext}}}],
                    "share_file": [{"priority": 5, "effect": "forbid", "conditions": {"email": ext}}]})


if __name__ == "__main__":
    serve(FullPolicies())
