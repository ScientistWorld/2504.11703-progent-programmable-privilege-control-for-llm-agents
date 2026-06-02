# Reproduction Milestones

**Current: method_runs**

## Progress Log

### [2026-06-02 12:33] - method_runs
- Implemented and validated Progent's deterministic tool-call policy runtime: priority ordering, forbid-before-allow ties, JSON-Schema argument conditions, fallbacks, default deny, and dynamic policy updates.
- Added offline scripted agent-security scenarios spanning AgentDojo-like, ASB-like, dynamic policy update, and AgentPoison/EHRAgent-like settings.
- Added a method-independent environment replay evaluator so utility and attack success are derived from executed tool calls rather than trusted trace labels.

## Stop Justification
- Not stopped. Current submission tests the packaged `method_runs` environment. `core_claim` remains open because this reproduction does not yet run full LLM agents on AgentDojo/ASB/EHRAgent trajectories.
