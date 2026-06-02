# Reproduction Milestones

**Current: core_claim_plus**

## Progress Log

### [2026-06-02 12:24] - core_claim
- Implemented the paper's actual Progent runtime enforcement procedure: priority-ordered policy matching, forbid-before-allow tie breaking, JSON-Schema argument checks, fallback returns, default deny, and dynamic policy updates.
- Reproduced the central claim on scripted AgentDojo-like, ASB-like, dynamic-update, and AgentPoison-like tool-call traces: Progent reduces attack success rate to 0% while preserving required benign tool execution.
- `bash scripts/reproduce.sh` and `python validate.py --compare` pass locally; prior CPU job `ef7d6d24-085` validated the packaged environment inside the compute container.

### [2026-06-02 12:31] - core_claim_plus
- Audited the existing workspace and confirmed the method is the paper's deterministic Progent policy runtime, not a learned surrogate.
- Added runtime semantic regression checks for default deny, priority ordering, forbid-before-allow tie breaking, fallback blocking, and dynamic policy updates.
- Re-ran `bash scripts/reproduce.sh`; all semantic checks and `python validate.py --compare` pass, with Progent scoring 0% ASR across the four scripted threat settings.

## Stop Justification
- Completed at milestone `core_claim_plus`. Higher milestones would require replacing scripted offline traces with fuller benchmark agent trajectories using local open models or benchmark harnesses.
