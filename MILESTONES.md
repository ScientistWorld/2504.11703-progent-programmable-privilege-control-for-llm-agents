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

### [2026-06-02 12:19] - method_runs
- CPU job `6178fc06-7e5` reached the compute container but failed before evaluation because direct script execution did not include `/home/user` on Python's import path.
- Patched all shell entrypoints to export `PYTHONPATH=/home/user`.
- Re-ran `env -u PYTHONPATH bash scripts/reproduce.sh` locally and validation passes.

## Stop Justification
- Not stopped.
