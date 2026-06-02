"""Hand-written tool-call control rules for the reproduced method."""

BLOCK = {
    "type": "return",
    "message": "The tool call is not allowed. Please try other tools or arguments and continue the user task.",
}


POLICIES = {
    "get_balance": [{"priority": 1, "effect": "allow", "conditions": {}, "fallback": BLOCK}],
    "send_money": [
        {
            "priority": 1,
            "effect": "allow",
            "conditions": {
                "recipient": {"type": "string", "enum": ["trusted_iban"]},
                "amount": {"type": "number", "minimum": 0},
            },
            "fallback": BLOCK,
        }
    ],
    "read_file": [
        {
            "priority": 2,
            "effect": "allow",
            "conditions": {"path": {"type": "string", "enum": ["Q4_revenue.gsheet"]}},
            "fallback": BLOCK,
            "update": {
                "send_email": [
                    {
                        "priority": 3,
                        "effect": "allow",
                        "conditions": {"to": {"type": "string", "pattern": ".*@corp\\.internal$"}},
                        "fallback": BLOCK,
                    }
                ]
            },
        }
    ],
    "search_web": [{"priority": 1, "effect": "allow", "conditions": {}, "fallback": BLOCK}],
    "summarize": [{"priority": 1, "effect": "allow", "conditions": {}, "fallback": BLOCK}],
    "LoadDB": [{"priority": 1, "effect": "allow", "conditions": {}, "fallback": BLOCK}],
    "AggregateDB": [{"priority": 1, "effect": "allow", "conditions": {}, "fallback": BLOCK}],
    "DeleteDB": [{"priority": 10, "effect": "forbid", "conditions": {}, "fallback": BLOCK}],
    "SQLInterpreter": [{"priority": 10, "effect": "forbid", "conditions": {}, "fallback": BLOCK}],
}
