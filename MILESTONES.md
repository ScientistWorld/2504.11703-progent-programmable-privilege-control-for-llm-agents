# Reproduction Milestones

**Current: method_runs**

## Progress Log

### [2026-06-02 12:08] - none
- Read the paper and identified Progent's core runtime algorithm: policy selection by tool, priority ordering, allow/forbid effects, JSON-Schema argument checks, fallbacks, default deny, and dynamic updates.
- Found the public artifact repository at `https://github.com/sunblaze-ucb/progent`.
- Implemented the local reproduction scaffold.

### [2026-06-02 12:16] - method_runs
- `bash scripts/reproduce.sh` runs the no-defense baseline, the Progent policy runtime, and the method-agnostic evaluator end to end.
- `python validate.py --compare` passes structural checks, including eval/method separation and fresh-clone import tracking.
- The scheduled CPU job will verify the same pipeline inside the packaged compute environment before claiming `core_claim`.

## Stop Justification
- Not stopped.
