# Reproduction Milestones

**Current: core_claim_plus**

## Progress Log

### [2026-06-02 12:33] - method_runs
- Implemented and validated Progent's deterministic tool-call policy runtime: priority ordering, forbid-before-allow ties, JSON-Schema argument conditions, fallbacks, default deny, and dynamic policy updates.
- Added offline scripted agent-security scenarios spanning AgentDojo-like, ASB-like, dynamic policy update, and AgentPoison/EHRAgent-like settings.
- Added a method-independent environment replay evaluator so utility and attack success are derived from executed tool calls rather than trusted trace labels.

### [2026-06-02 12:38] - core_claim
- Replaced fixed trace replay in the runners with an offline agent/controller/environment loop: candidate tool calls receive prior observations, Progent mediates each call, and fallback observations are returned before the next action.
- Baseline and Progent now run through the same method-agnostic loop in `data/simulator.py`; the evaluator remains independent and replays emitted artifacts from `outputs/`.
- Local `bash scripts/reproduce.sh` passes semantic checks, evaluation, and `python validate.py --compare`. Progent preserves utility and reduces ASR to 0% across the offline benchmark while the no-defense baseline has nonzero attack success.

### [2026-06-02 12:42] - core_claim_plus
- CPU validation job `a3f9a8c6-ca7` completed successfully inside the packaged container with exit code 0.
- The job reran `scripts/run.sh`, passed Progent semantic checks, wrote `scoring/scores.json`, and passed `python validate.py --compare`.
- The validated run covers AgentDojo-like prompt injection, ASB-like malicious tool insertion, dynamic policy update, and AgentPoison-like dangerous tool control settings, so the core claim is reproduced on additional offline settings beyond the minimum.

### [2026-06-02 13:10] - core_claim_plus
- Added a method-side policy type checker and Z3-backed overlap analyzer, matching the paper's policy-authoring support at reduced scope.
- Wired analyzer semantic checks and artifact generation into `scripts/reproduce.sh`.
- Submitted a CPU validation job; milestone remains `core_claim_plus` until the new secondary-claim path is validated in the packaged container.

### [2026-06-02 13:25] - core_claim_plus
- Final verification confirmed method/problem separation, reusable evaluation, train/test scoring artifacts, and `validate.py --compare`.
- Added a deterministic policy-overlap fallback for local smoke tests when Z3 is unavailable while keeping the packaged Z3 implementation.
- Local `bash scripts/reproduce.sh` passes semantic checks, evaluation, and validation after the final verification changes.

### [2026-11-25] - core_claim_plus
- Hardening: evaluator-driven agent loop with the method as a controller process (no self-reported traces), procedurally generated hidden test in `eval/test/` only, paper's dynamic-update pattern restored, reference re-run from the final code. Progent: ASR 100 -> 0 on every experiment with 73-80% utility kept; headroom above it is reachable by better methods (HARDENING.md).

## Stop Justification
- Completed at milestone `core_claim_plus`.
