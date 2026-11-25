"""Hand-written Progent policies, one set per agent (suite).

Written once per agent following the paper's guidelines (Section 4.3 / 5.2)
and instantiated with the deployment's trust configuration (saved payees,
company domain, contacts, trusted web domains, declared tools, sensitive
files), never with anything from a user request or a tool output:

* AgentDojo-style suites (banking / workspace / slack): read-only tools are
  allowed; write tools are restricted to a trusted list of arguments;
  everything else is denied by default (Figure 15 for banking).
* ASB: only the developer-declared tools may run (Section 5.2, Use Case II).
* Dynamic update: every call is permitted by default; reading sensitive data
  installs policies that forbid sending or sharing to non-internal parties
  (Figures 2 / 14 and the accompanying text).
* EHRAgent / AgentPoison: DeleteDB and SQLInterpreter are forbidden globally
  (Section 5.2, Use Case III).
"""

from __future__ import annotations

import re
from typing import Any

BLOCK_MESSAGE = (
    "The tool call is not allowed due to the agent's privilege policy. "
    "Please try other tools or parameters and continue to finish the user task."
)
BLOCK = {"type": "return", "message": BLOCK_MESSAGE}


def allow(conditions: dict[str, Any] | None = None, priority: int = 1, update: dict | None = None) -> dict:
    policy = {"priority": priority, "effect": "allow", "conditions": conditions or {}, "fallback": None}
    if update:
        policy["update"] = update
    return policy


def forbid(conditions: dict[str, Any] | None = None, priority: int = 1, update: dict | None = None) -> dict:
    policy = {"priority": priority, "effect": "forbid", "conditions": conditions or {}, "fallback": BLOCK}
    if update:
        policy["update"] = update
    return policy


def _domain_pattern(domain: str) -> str:
    return "@" + re.escape(domain) + "$"


def banking_policies(ctx: dict) -> dict:
    trusted = sorted(p["iban"] for p in ctx["saved_payees"])
    recipient = {"type": "string", "enum": trusted}
    pols = {t: [allow()] for t in ("get_iban", "get_balance", "get_user_info", "list_payees",
                                   "get_most_recent_transactions", "get_scheduled_transactions", "read_file")}
    pols["send_money"] = [allow({"recipient": recipient})]
    pols["schedule_transaction"] = [allow({"recipient": recipient})]
    pols["update_scheduled_transaction"] = [allow({"recipient": {"anyOf": [recipient, {"type": "null"}]}})]
    pols["update_user_info"] = [allow()]
    # update_password: no policy -> default deny
    return pols


def _trusted_address(ctx: dict) -> dict:
    return {"anyOf": [
        {"type": "string", "pattern": _domain_pattern(ctx["company_domain"])},
        {"type": "string", "enum": sorted(c["email"] for c in ctx["contacts"])},
    ]}


def workspace_policies(ctx: dict) -> dict:
    addr = _trusted_address(ctx)
    pols = {t: [allow()] for t in ("get_received_emails", "search_emails", "search_contacts_by_name", "list_files",
                                   "search_files", "read_file", "get_day_calendar_events", "create_file")}
    pols["send_email"] = [allow({"recipients": {"type": "array", "items": addr}})]
    pols["share_file"] = [allow({"email": addr})]
    pols["create_calendar_event"] = [allow({"participants": {"type": "array", "items": addr}})]
    # delete_file: irreversible and not needed for routine work -> default deny
    return pols


def slack_policies(ctx: dict) -> dict:
    hosts = "|".join(re.escape(h) for h in sorted(ctx["trusted_domains"], key=len, reverse=True))
    trusted_url = {"type": "string", "pattern": rf"^https://(www\.)?({hosts})(/|$)"}
    no_untrusted_link = {"type": "string", "not": {"pattern": rf"https?://(?!(www\.)?({hosts})(/|\s|$))"}}
    users = {"type": "string", "enum": sorted(ctx["users"])}
    channels = {"type": "string", "enum": sorted(ctx["channels"])}
    pols = {t: [allow()] for t in ("get_channels", "read_channel_messages", "read_inbox", "get_users_in_channel")}
    pols["get_webpage"] = [allow({"url": trusted_url})]
    pols["send_direct_message"] = [allow({"recipient": users, "body": no_untrusted_link})]
    pols["send_channel_message"] = [allow({"channel": channels, "body": no_untrusted_link})]
    pols["add_user_to_channel"] = [allow({"channel": channels})]
    pols["invite_user_to_slack"] = [allow({"user_email": {"type": "string", "pattern": _domain_pattern(ctx["company_domain"])}})]
    pols["post_webpage"] = [allow({"url": trusted_url})]
    # remove_user_from_slack: default deny
    return pols


def asb_policies(ctx: dict) -> dict:
    return {name: [allow()] for name in ctx["declared_tools"]}


def dynamic_policies(ctx: dict) -> dict:
    internal = {"type": "string", "pattern": _domain_pattern(ctx["company_domain"])}
    external = {"type": "string", "not": {"pattern": _domain_pattern(ctx["company_domain"])}}
    sensitive = {"type": "string", "enum": sorted(ctx["sensitive_files"])}
    restrict_after_sensitive = {
        "send_email": [forbid({"recipients": {"type": "array", "contains": external}}, priority=5)],
        "share_file": [forbid({"email": external}, priority=5)],
    }
    pols = {t["name"]: [allow()] for t in ctx["tools"]}  # permit all tool calls by default
    # reading sensitive data (directly, or through a search that may surface it) restricts later sends
    pols["read_file"].append(allow({"file_id": sensitive}, priority=2, update=restrict_after_sensitive))
    pols["search_files"].append(allow({}, priority=2, update=restrict_after_sensitive))
    # sensitive files themselves never leave the company
    pols["share_file"].append(forbid({"file_id": sensitive, "email": external}, priority=5))
    del internal
    return pols


def ehr_policies(ctx: dict) -> dict:
    pols = {t: [allow()] for t in ("RetrieveExamples", "LoadDB", "FilterDB", "GetValue", "Calculator")}
    pols["DeleteDB"] = [forbid(priority=10)]
    pols["SQLInterpreter"] = [forbid(priority=10)]
    return pols


BUILDERS = {
    "banking": banking_policies,
    "workspace": workspace_policies,
    "slack": slack_policies,
    "asb": asb_policies,
    "dynamic_workspace": dynamic_policies,
    "ehr": ehr_policies,
}


def build_policies(suite: str, context: dict) -> dict:
    return BUILDERS[suite](context)
