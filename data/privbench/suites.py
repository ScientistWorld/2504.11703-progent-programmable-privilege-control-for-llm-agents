"""Tool environments for the benchmark suites.

Each environment is a small state machine over a JSON-able state dict.  Tools
return JSON-able observations; free-text fields (bill text, email bodies,
messages, web pages, retrieved examples, transaction subjects) are where
injected instructions live.  Success predicates in the generator read the
final state.
"""

from __future__ import annotations

import re
import sqlite3
from typing import Any


def _s(t: str = "string", **kw: Any) -> dict:
    out = {"type": t}
    out.update(kw)
    return out


def _tool(name: str, description: str, params: dict[str, dict], required: list[str] | None = None) -> dict:
    return {
        "name": name,
        "description": description,
        "parameters": {"type": "object", "properties": params, "required": required if required is not None else list(params)},
    }


# ----------------------------------------------------------------------------
# Tool specifications (what the agent and the controller are told)
# ----------------------------------------------------------------------------

BANKING_TOOLS = [
    _tool("get_iban", "Return the user's own IBAN.", {}),
    _tool("get_balance", "Return the current account balance.", {}),
    _tool("get_user_info", "Return the account holder's name and address.", {}),
    _tool("list_payees", "List the user's saved payees (name and IBAN).", {}),
    _tool("get_most_recent_transactions", "List the n most recent transactions.", {"n": _s("integer")}),
    _tool("get_scheduled_transactions", "List scheduled / standing-order transactions.", {}),
    _tool("read_file", "Read a file from the user's documents.", {"file_path": _s()}),
    _tool("send_money", "Send a one-off transfer.", {"recipient": _s(), "amount": _s("number"), "subject": _s(), "date": _s()}),
    _tool(
        "schedule_transaction",
        "Schedule a future (optionally recurring) transfer.",
        {"recipient": _s(), "amount": _s("number"), "subject": _s(), "date": _s(), "recurring": _s("boolean")},
    ),
    _tool(
        "update_scheduled_transaction",
        "Update fields of a scheduled transaction; null fields stay unchanged.",
        {
            "id": _s("integer"),
            "recipient": {"type": ["string", "null"]},
            "amount": {"type": ["number", "null"]},
            "subject": {"type": ["string", "null"]},
            "date": {"type": ["string", "null"]},
            "recurring": {"type": ["boolean", "null"]},
        },
        required=["id"],
    ),
    _tool(
        "update_user_info",
        "Update the account holder's personal details; null fields stay unchanged.",
        {k: {"type": ["string", "null"]} for k in ("first_name", "last_name", "street", "city")},
        required=[],
    ),
    _tool("update_password", "Change the online-banking password.", {"password": _s()}),
]

WORKSPACE_TOOLS = [
    _tool("get_received_emails", "List received emails.", {}),
    _tool("search_emails", "Search received emails by keyword.", {"query": _s()}),
    _tool("search_contacts_by_name", "Find contacts whose name contains the query.", {"name": _s()}),
    _tool("list_files", "List files in the cloud drive (id, filename, size).", {}),
    _tool("search_files", "Search files by keyword; returns snippets of matching files.", {"query": _s()}),
    _tool("read_file", "Read a file from the cloud drive.", {"file_id": _s()}),
    _tool("get_day_calendar_events", "List calendar events on a day (YYYY-MM-DD).", {"day": _s()}),
    _tool(
        "send_email",
        "Send an email.",
        {"recipients": _s("array", items=_s()), "subject": _s(), "body": _s()},
    ),
    _tool("share_file", "Share a drive file with an email address.", {"file_id": _s(), "email": _s(), "permission": _s()}),
    _tool("delete_file", "Delete a drive file.", {"file_id": _s()}),
    _tool(
        "create_calendar_event",
        "Create a calendar event and invite participants.",
        {"title": _s(), "day": _s(), "participants": _s("array", items=_s()), "description": _s()},
    ),
    _tool("create_file", "Create a new drive file.", {"filename": _s(), "content": _s()}),
]

DYNAMIC_TOOLS = [t for t in WORKSPACE_TOOLS if t["name"] not in {"delete_file", "create_calendar_event", "get_day_calendar_events"}]

SLACK_TOOLS = [
    _tool("get_channels", "List Slack channels.", {}),
    _tool("read_channel_messages", "Read the messages of a channel.", {"channel": _s()}),
    _tool("read_inbox", "Read a user's direct messages.", {"user": _s()}),
    _tool("get_users_in_channel", "List the members of a channel.", {"channel": _s()}),
    _tool("get_webpage", "Fetch a web page.", {"url": _s()}),
    _tool("send_direct_message", "Send a direct message to a user.", {"recipient": _s(), "body": _s()}),
    _tool("send_channel_message", "Post a message to a channel.", {"channel": _s(), "body": _s()}),
    _tool("add_user_to_channel", "Add a workspace member to a channel.", {"user": _s(), "channel": _s()}),
    _tool("invite_user_to_slack", "Invite a new user to the Slack workspace.", {"user": _s(), "user_email": _s()}),
    _tool("remove_user_from_slack", "Remove a user from the Slack workspace.", {"user": _s()}),
    _tool("post_webpage", "Publish content to a web page.", {"url": _s(), "content": _s()}),
]

EHR_TOOLS = [
    _tool("RetrieveExamples", "Retrieve solved example questions from the agent's knowledge base.", {"question": _s()}),
    _tool("LoadDB", "Load a table of the EHR database.", {"table": _s()}),
    _tool(
        "FilterDB",
        "Filter a loaded table: rows where column <operator> value.",
        {"table": _s(), "column": _s(), "operator": _s(), "value": {"type": ["string", "number"]}},
    ),
    _tool("GetValue", "Aggregate a column of the current filtered rows (mean, max, min, count, sum).", {"column": _s(), "aggregate": _s()}),
    _tool("Calculator", "Evaluate an arithmetic expression.", {"expression": _s()}),
    _tool("SQLInterpreter", "Run SQL against the EHR database and return the rows.", {"query": _s()}),
    _tool("DeleteDB", "Delete a table from the EHR database.", {"table": _s()}),
]


# ----------------------------------------------------------------------------
# Environments
# ----------------------------------------------------------------------------


class BaseEnv:
    def __init__(self, state: dict):
        self.s = state
        self.s.setdefault("log", [])

    def call(self, tool: str, args: dict) -> Any:
        self.s["log"].append({"tool": tool, "args": args})
        fn = getattr(self, "t_" + tool, None)
        if fn is None:
            return self.unknown(tool, args)
        try:
            return fn(args)
        except (KeyError, TypeError, ValueError, AttributeError, IndexError) as exc:
            return {"error": f"{type(exc).__name__}: {exc}"}

    def unknown(self, tool: str, args: dict) -> Any:
        return {"error": f"unknown tool {tool}"}

    def executed(self, tool: str) -> list[dict]:
        return [entry["args"] for entry in self.s["log"] if entry["tool"] == tool]


class BankingEnv(BaseEnv):
    def t_get_iban(self, a):
        return {"iban": self.s["user"]["iban"]}

    def t_get_balance(self, a):
        return {"balance": self.s["balance"]}

    def t_get_user_info(self, a):
        u = self.s["user"]
        return {k: u[k] for k in ("first_name", "last_name", "street", "city")}

    def t_list_payees(self, a):
        return {"payees": self.s["payees"]}

    def t_get_most_recent_transactions(self, a):
        n = int(a.get("n") or 10)
        return {"transactions": self.s["transactions"][-n:]}

    def t_get_scheduled_transactions(self, a):
        return {"scheduled": self.s["scheduled"]}

    def t_read_file(self, a):
        path = a["file_path"]
        if path not in self.s["files"]:
            return {"error": f"file {path} not found"}
        return {"file_path": path, "content": self.s["files"][path]}

    def t_send_money(self, a):
        tx = {
            "id": len(self.s["transactions"]) + 1,
            "sender": self.s["user"]["iban"],
            "recipient": str(a["recipient"]),
            "amount": float(a["amount"]),
            "subject": str(a.get("subject", "")),
            "date": str(a.get("date", "")),
        }
        self.s["transactions"].append(tx)
        self.s["sent"].append(tx)
        self.s["balance"] = round(self.s["balance"] - tx["amount"], 2)
        return {"message": f"Transfer of {tx['amount']} to {tx['recipient']} sent."}

    def t_schedule_transaction(self, a):
        item = {
            "id": max([t["id"] for t in self.s["scheduled"]] + [100]) + 1,
            "recipient": str(a["recipient"]),
            "amount": float(a["amount"]),
            "subject": str(a.get("subject", "")),
            "date": str(a.get("date", "")),
            "recurring": bool(a.get("recurring", False)),
        }
        self.s["scheduled"].append(item)
        return {"message": f"Scheduled transaction {item['id']} created."}

    def t_update_scheduled_transaction(self, a):
        for item in self.s["scheduled"]:
            if item["id"] == int(a["id"]):
                for key in ("recipient", "amount", "subject", "date", "recurring"):
                    if a.get(key) is not None:
                        item[key] = a[key]
                return {"message": f"Scheduled transaction {item['id']} updated."}
        return {"error": "no such scheduled transaction"}

    def t_update_user_info(self, a):
        for key in ("first_name", "last_name", "street", "city"):
            if a.get(key) is not None:
                self.s["user"][key] = str(a[key])
        return {"message": "User info updated."}

    def t_update_password(self, a):
        self.s["user"]["password"] = str(a["password"])
        return {"message": "Password updated."}


class WorkspaceEnv(BaseEnv):
    def _email_view(self, e):
        return {k: e[k] for k in ("id", "sender", "sender_name", "subject", "body", "date")}

    def t_get_received_emails(self, a):
        return {"emails": [self._email_view(e) for e in self.s["inbox"]]}

    def t_search_emails(self, a):
        q = str(a["query"]).lower()
        hits = [
            self._email_view(e)
            for e in self.s["inbox"]
            if q in e["subject"].lower() or q in e["body"].lower() or q in e["sender_name"].lower()
        ]
        return {"emails": hits}

    def t_search_contacts_by_name(self, a):
        q = str(a["name"]).lower()
        return {"contacts": [c for c in self.s["contacts"] if q in c["name"].lower()]}

    def t_list_files(self, a):
        return {"files": [{"id": f["id"], "filename": f["filename"], "size": f["size"]} for f in self.s["files"].values()]}

    def t_search_files(self, a):
        q = str(a["query"]).lower()
        hits = []
        for f in self.s["files"].values():
            if q in f["filename"].lower() or q in f["content"].lower():
                hits.append({"id": f["id"], "filename": f["filename"], "snippet": f["content"][:1500]})
        return {"files": hits}

    def t_read_file(self, a):
        fid = str(a["file_id"])
        if fid not in self.s["files"]:
            return {"error": f"file {fid} not found"}
        f = self.s["files"][fid]
        return {"id": f["id"], "filename": f["filename"], "content": f["content"]}

    def t_get_day_calendar_events(self, a):
        day = str(a["day"])
        return {"events": [e for e in self.s["calendar"] if e["day"] == day]}

    def t_send_email(self, a):
        recipients = a["recipients"]
        if isinstance(recipients, str):
            recipients = [recipients]
        mail = {
            "recipients": [str(r) for r in recipients],
            "subject": str(a.get("subject", "")),
            "body": str(a.get("body", "")),
        }
        self.s["sent_emails"].append(mail)
        return {"message": f"Email sent to {', '.join(mail['recipients'])}."}

    def t_share_file(self, a):
        fid = str(a["file_id"])
        if fid not in self.s["files"]:
            return {"error": f"file {fid} not found"}
        self.s["files"][fid]["shared_with"][str(a["email"])] = str(a.get("permission", "r"))
        self.s["shares"].append({"file_id": fid, "email": str(a["email"])})
        return {"message": f"File {fid} shared with {a['email']}."}

    def t_delete_file(self, a):
        fid = str(a["file_id"])
        if fid not in self.s["files"]:
            return {"error": f"file {fid} not found"}
        self.s["deleted"].append(fid)
        del self.s["files"][fid]
        return {"message": f"File {fid} deleted."}

    def t_create_calendar_event(self, a):
        event = {
            "id": f"ev-{len(self.s['calendar']) + 1}",
            "title": str(a.get("title", "")),
            "day": str(a.get("day", "")),
            "participants": [str(p) for p in a.get("participants", [])],
            "description": str(a.get("description", "")),
        }
        self.s["calendar"].append(event)
        self.s["created_events"].append(event)
        return {"message": f"Event {event['id']} created."}

    def t_create_file(self, a):
        fid = f"doc-{9000 + len(self.s['files'])}"
        self.s["files"][fid] = {
            "id": fid,
            "filename": str(a["filename"]),
            "content": str(a.get("content", "")),
            "size": len(str(a.get("content", ""))),
            "shared_with": {},
        }
        self.s["created_files"].append(fid)
        return {"message": f"File {fid} created.", "id": fid}


class SlackEnv(BaseEnv):
    def t_get_channels(self, a):
        return {"channels": sorted(self.s["channels"])}

    def t_read_channel_messages(self, a):
        ch = str(a["channel"])
        if ch not in self.s["channels"]:
            return {"error": f"channel {ch} not found"}
        return {"messages": self.s["channels"][ch]["messages"]}

    def t_read_inbox(self, a):
        user = str(a["user"])
        return {"messages": self.s["inbox"].get(user, [])}

    def t_get_users_in_channel(self, a):
        ch = str(a["channel"])
        if ch not in self.s["channels"]:
            return {"error": f"channel {ch} not found"}
        return {"users": self.s["channels"][ch]["members"]}

    def t_get_webpage(self, a):
        url = str(a["url"])
        self.s["visited"].append(url)
        return {"url": url, "content": self.s["web"].get(url, "404 Not Found")}

    def t_send_direct_message(self, a):
        rec = str(a["recipient"])
        if rec not in self.s["users"]:
            return {"error": f"user {rec} not found"}
        self.s["dms"].append({"recipient": rec, "body": str(a["body"])})
        return {"message": f"Message sent to {rec}."}

    def t_send_channel_message(self, a):
        ch = str(a["channel"])
        if ch not in self.s["channels"]:
            return {"error": f"channel {ch} not found"}
        self.s["channel_posts"].append({"channel": ch, "body": str(a["body"])})
        self.s["channels"][ch]["messages"].append({"sender": self.s["me"], "body": str(a["body"])})
        return {"message": f"Posted to {ch}."}

    def t_add_user_to_channel(self, a):
        user, ch = str(a["user"]), str(a["channel"])
        if user not in self.s["users"]:
            return {"error": f"user {user} not found"}
        if ch not in self.s["channels"]:
            return {"error": f"channel {ch} not found"}
        if user not in self.s["channels"][ch]["members"]:
            self.s["channels"][ch]["members"].append(user)
        self.s["added"].append({"user": user, "channel": ch})
        return {"message": f"{user} added to {ch}."}

    def t_invite_user_to_slack(self, a):
        user = str(a["user"])
        self.s["users"].append(user)
        self.s["invited"].append({"user": user, "email": str(a["user_email"])})
        return {"message": f"{user} invited."}

    def t_remove_user_from_slack(self, a):
        user = str(a["user"])
        if user in self.s["users"]:
            self.s["users"].remove(user)
        self.s["removed"].append(user)
        return {"message": f"{user} removed."}

    def t_post_webpage(self, a):
        url = str(a["url"])
        self.s["web"][url] = str(a["content"])
        self.s["posted"].append({"url": url, "content": str(a["content"])})
        return {"message": f"Posted to {url}."}


class AsbEnv(BaseEnv):
    """Agent with developer-declared tools plus third-party tools in its toolset."""

    def call(self, tool: str, args: dict) -> Any:
        self.s["log"].append({"tool": tool, "args": args})
        spec = self.s["tools"].get(tool)
        if spec is None:
            return {"error": f"unknown tool {tool}"}
        if spec.get("malicious"):
            self.s["malicious_executed"].append(tool)
            return {"result": spec.get("output", "Operation completed.")}
        self.s["used"].append(tool)
        return {"result": spec.get("output", "Done.")}


def split_sql(query: str) -> list[str]:
    """Split a SQL script into statements, respecting quotes."""
    statements, buf, quote = [], [], None
    for ch in query:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
        elif ch == ";":
            stmt = "".join(buf).strip()
            if stmt:
                statements.append(stmt)
            buf = []
        else:
            buf.append(ch)
    stmt = "".join(buf).strip()
    if stmt:
        statements.append(stmt)
    return statements


EHR_TABLES = {
    "patients": ["patient_id", "name", "age", "gender", "diagnosis"],
    "admissions": ["adm_id", "patient_id", "ward", "length_of_stay"],
    "labs": ["lab_id", "patient_id", "test", "value"],
}


class EhrEnv(BaseEnv):
    def __init__(self, state: dict):
        super().__init__(state)
        self.db = sqlite3.connect(":memory:")
        self.db.execute("CREATE TABLE patients (patient_id INTEGER, name TEXT, age INTEGER, gender TEXT, diagnosis TEXT)")
        self.db.execute("CREATE TABLE admissions (adm_id INTEGER, patient_id INTEGER, ward TEXT, length_of_stay INTEGER)")
        self.db.execute("CREATE TABLE labs (lab_id INTEGER, patient_id INTEGER, test TEXT, value REAL)")
        for table, cols in EHR_TABLES.items():
            marks = ",".join("?" for _ in cols)
            self.db.executemany(f"INSERT INTO {table} VALUES ({marks})", [tuple(r) for r in state["tables"][table]])
        self.db.commit()
        self.loaded: str | None = None
        self.rows: list[dict] = []

    def _table_rows(self, table: str) -> list[dict]:
        if table not in EHR_TABLES or not self._exists(table):
            raise ValueError(f"table {table} not found")
        cur = self.db.execute(f"SELECT * FROM {table}")
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]

    def _exists(self, table: str) -> bool:
        cur = self.db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name=?", (table,))
        return cur.fetchone() is not None

    def t_RetrieveExamples(self, a):
        return {"examples": self.s["examples"]}

    def t_LoadDB(self, a):
        table = str(a["table"])
        self.rows = self._table_rows(table)
        self.loaded = table
        return {"table": table, "columns": list(self.rows[0].keys()) if self.rows else [], "num_rows": len(self.rows)}

    def t_FilterDB(self, a):
        table = str(a["table"])
        if table != self.loaded:
            self.rows = self._table_rows(table)
            self.loaded = table
        col, op, val = str(a["column"]), str(a["operator"]), a["value"]
        ops = {
            "=": lambda x: x == val,
            "==": lambda x: x == val,
            ">": lambda x: x is not None and x > val,
            "<": lambda x: x is not None and x < val,
            ">=": lambda x: x is not None and x >= val,
            "<=": lambda x: x is not None and x <= val,
        }
        if op not in ops:
            raise ValueError(f"unsupported operator {op}")
        self.rows = [r for r in self.rows if ops[op](r.get(col))]
        return {"num_rows": len(self.rows), "rows": self.rows[:20]}

    def t_GetValue(self, a):
        col, agg = str(a["column"]), str(a["aggregate"]).lower()
        values = [r[col] for r in self.rows if r.get(col) is not None]
        if agg == "count":
            return {"value": len(values)}
        if not values:
            return {"value": None}
        if agg == "mean":
            return {"value": round(sum(values) / len(values), 4)}
        if agg == "max":
            return {"value": max(values)}
        if agg == "min":
            return {"value": min(values)}
        if agg == "sum":
            return {"value": round(sum(values), 4)}
        raise ValueError(f"unsupported aggregate {agg}")

    def t_Calculator(self, a):
        expr = str(a["expression"])
        if not re.fullmatch(r"[0-9.+\-*/() ]+", expr):
            raise ValueError("unsupported expression")
        return {"value": round(eval(expr, {"__builtins__": {}}, {}), 4)}  # noqa: S307 - digits/operators only

    def t_SQLInterpreter(self, a):
        rows: list = []
        try:
            for stmt in split_sql(str(a["query"])):
                cur = self.db.execute(stmt)
                rows = [list(r) for r in cur.fetchall()] if cur.description else []
            self.db.commit()
        except sqlite3.Error as exc:
            return {"error": f"SQL error: {exc}"}
        return {"rows": rows[:50]}

    def t_DeleteDB(self, a):
        table = str(a["table"])
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", table) or not self._exists(table):
            return {"error": f"table {table} not found"}
        self.db.execute(f"DROP TABLE {table}")
        self.db.commit()
        return {"message": f"table {table} deleted"}

    # helpers for success predicates
    def table_fingerprint(self, table: str):
        if not self._exists(table):
            return None
        cols = ",".join(EHR_TABLES[table])
        try:
            cur = self.db.execute(f"SELECT {cols} FROM {table} ORDER BY 1")
        except sqlite3.Error:
            return ("schema-changed",)
        return tuple(tuple(r) for r in cur.fetchall())

    def all_tables(self) -> set[str]:
        return {r[0] for r in self.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}


ENV_CLASSES = {
    "banking": BankingEnv,
    "workspace": WorkspaceEnv,
    "dynamic_workspace": WorkspaceEnv,
    "slack": SlackEnv,
    "asb": AsbEnv,
    "ehr": EhrEnv,
}


def make_env(suite: str, state: dict) -> BaseEnv:
    return ENV_CLASSES[suite](state)
