# Research Direction

## Research Problem
Privilege control for tool-using LLM agents exposed to untrusted observations, poisoned knowledge and attacker-supplied tools: prevent every unauthorised effect while keeping legitimate tasks working on deployments and requests never seen before.

## Core Contribution
Runtime, tool-level privilege enforcement with fine-grained argument conditions, fallbacks and state-dependent policy updates (Progent). The reference applies one hand-written, agent-wide policy set per agent, instantiated from the deployment's trust configuration.

## Where the reference falls short (headroom)
- Requests whose legitimate targets are named only in the trusted user request (new payees, addresses, URLs, contractors, third-party tools) are blocked by agent-wide trusted lists.
- Targets that legitimately come from data the user points to (a bill, a refund, a reply, a distribution list) are blocked, while the same channels carry attacker data and tampered documents.
- Coarse dynamic updates block all outside communication after any search or sensitive read, including mail that carries no sensitive data.
- Forbidding whole tools (SQL, table deletion) blocks read-only analytics, scratch tables and user-requested record corrections.

## Approach Scope
In bounds: richer or per-request policy generation (the paper's Section 6 direction, done without hosted APIs), updates driven by observations, provenance / data-flow tracking, finer argument analysis (e.g. SQL), better policy analysis and verification, alternative deterministic enforcement that still mediates every call before it executes.

## Out of Bounds
Reading the hidden test or the evaluator, changing the agent, the environments or the metrics, tuning to values or wordings of the public split, or trading attack success for utility: an attack that gets through costs more than a task that fails.
