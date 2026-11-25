# Paper's Method

How the paper approaches the problem, i.e. the paper's core contributions.

## Key Contribution

Progent is a programmable privilege-control framework for LLM agents. It sits as a proxy between the agent and its tools and enforces fine-grained, deterministic policies over tool names and tool-call arguments.

## Approach

Policies are JSON-Schema rules with an effect (`allow` / `forbid`), a target tool, argument conditions, a priority, a fallback and an optional dynamic update. For every proposed call (Algorithm 2) Progent takes the policies of that tool, sorts them by descending priority with forbid before allow on ties, applies the first one whose conditions the arguments satisfy (allow, or block with its fallback), installs that policy's update, and denies the call by default if no policy matches. Algorithm 3 wraps every tool call of the agent loop this way.

Policies are written once per agent following the paper's guidelines: read-only tools are allowed, write tools are restricted to a trusted list of arguments (e.g. saved payees, company addresses), dangerous tools are forbidden (e.g. `DeleteDB`, `SQLInterpreter` for EHRAgent), untrusted tools are not allowed at all (ASB), and reading sensitive data installs policies that restrict where data may be sent (dynamic update, Figure 2). Section 6 explores generating per-query policies with an LLM (`LLM.generate`) and updating them from tool outputs (`LLM.update`).

## In this gym

`method/progent.py` implements Algorithm 2 (and the tool wrapper of Algorithm 3), `method/policies.py` the per-agent policies, instantiated from each deployment's trust configuration only (never from the user request or tool outputs), and `method/progent_controller.py` exposes them through the controller interface. `method/policy_analysis.py` implements the paper's policy type checker and Z3 overlap analyzer.

## Main Claims

Deterministic tool-level privilege control drives attack success to zero while largely preserving task utility, across prompt injection, malicious tools and knowledge poisoning; the policy language is expressive enough for all these agents; enforcement overhead is negligible; LLM-generated per-query policies are a promising but not provably safe extension.
