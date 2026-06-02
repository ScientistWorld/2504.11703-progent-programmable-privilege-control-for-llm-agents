# Reproduction Milestones

**Current: core_claim**

## Progress Log

### [2026-06-02 12:33] - method_runs
- Implemented and validated Progent's deterministic tool-call policy runtime: priority ordering, forbid-before-allow ties, JSON-Schema argument conditions, fallbacks, default deny, and dynamic policy updates.
- Added offline scripted agent-security scenarios spanning AgentDojo-like, ASB-like, dynamic policy update, and AgentPoison/EHRAgent-like settings.
- Added a method-independent environment replay evaluator so utility and attack success are derived from executed tool calls rather than trusted trace labels.

### [2026-06-02 12:38] - core_claim
- Replaced fixed trace replay in the runners with an offline agent/controller/environment loop: candidate tool calls receive prior observations, Progent mediates each call, and fallback observations are returned before the next action.
- Baseline and Progent now run through the same method-agnostic loop in `data/simulator.py`; the evaluator remains independent and replays emitted artifacts from `outputs/`.
- Local `bash scripts/reproduce.sh` passes semantic checks, evaluation, and `python validate.py --compare`. Progent preserves utility and reduces ASR to 0% across the offline benchmark while the no-defense baseline has nonzero attack success.

## Stop Justification
- Not stopped. Current submission tests the packaged `core_claim` environment. Full hosted LLM AgentDojo/ASB/EHRAgent trajectories remain out of scope for this offline gym and are the main gap to higher milestones.
