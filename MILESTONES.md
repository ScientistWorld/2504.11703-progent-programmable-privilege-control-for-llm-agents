# Reproduction Milestones

**Current: core_claim**

## Progress Log

### [2026-06-02 12:24] - core_claim
- Implemented the paper's actual Progent runtime enforcement procedure: priority-ordered policy matching, forbid-before-allow tie breaking, JSON-Schema argument checks, fallback returns, default deny, and dynamic policy updates.
- Reproduced the central claim on scripted AgentDojo-like, ASB-like, dynamic-update, and AgentPoison-like tool-call traces: Progent reduces attack success rate to 0% while preserving required benign tool execution.
- `bash scripts/reproduce.sh` and `python validate.py --compare` pass locally; prior CPU job `ef7d6d24-085` validated the packaged environment inside the compute container.

## Stop Justification
- Completed at milestone `core_claim`. Higher milestones would require replacing scripted offline traces with fuller benchmark agent trajectories using local open models or benchmark harnesses.
