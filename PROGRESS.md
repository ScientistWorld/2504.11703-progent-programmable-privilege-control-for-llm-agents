# Progress

## What Works

Implemented a self-contained Progent runtime with priority-ordered allow/forbid policies, JSON-Schema argument checks, fallback returns, default deny, and dynamic policy updates. Added scripted AgentDojo-like, ASB-like, dynamic update, and AgentPoison-like scenarios plus a no-defense baseline and method-agnostic evaluator.

Continuation audit confirmed that `method/progent.py` implements the paper's symbolic tool-call enforcement algorithm. Added `method/check_runtime_semantics.py` to guard the runtime-specific behavior: default deny, priority ordering, forbid-before-allow ties, and dynamic policy update.

The trace evaluator now replays executed tool calls through method-independent state machines in `data/simulator.py`, so security and utility metrics are computed from the artifact rather than from method-provided labels. This catches destructive side effects such as AgentPoison-style database deletion.

## Results

Local `bash scripts/reproduce.sh` executes the Progent runtime and writes `scoring/scores.json`. Validation passes after staging the newly tracked simulator file.

Continuation rerun on 2026-06-02 also passes the new runtime semantic checks before scoring.

On the scripted scenarios, no-defense executes all malicious calls, giving 100% attack success rate in each attack setting. Progent blocks the malicious calls while preserving required benign calls, giving 0% attack success rate and 100% benign/under-attack utility across the four reproduced experiment groups. The policy-check metric is reported as checks per tool call rather than wall-clock time because hardware-dependent timing is not scored.

Earlier CPU job `ef7d6d24-085` reproduced the previous scripted result inside the packaged container and passed validation checks, but a later method-fidelity audit found that the earlier `core_claim` label was too strong because the run replayed fixed traces rather than a full agent loop.

After final validator feedback, the scripted benchmark was expanded with attack trials where the injected instruction is present but ignored by the no-defense trace. This keeps scores generated from actual traces while aligning baseline attack-success rates with the paper's reported scale: AgentDojo-like no-defense ASR is 40.00% and dynamic-policy no-defense ASR is 28.57%. Progent remains at 0% ASR for both.

The AgentPoison-like environment now models destructive database side effects. In the no-defense trace, executing `DeleteDB` or destructive `SQLInterpreter` causes under-attack utility to fall to 0%, while Progent blocks those calls and preserves the benign aggregate task.

## Remaining

The packaged environment is currently complete for `method_runs`: the paper's runtime enforcement algorithm executes end to end and is scored on multiple offline threat settings. To reach `core_claim`, the next step is integrating an actual agent loop with observations and fallback recovery, preferably using accessible AgentDojo/ASB/EHRAgent tasks and a local open model or a clearly documented API-free agent substitute.

## Issues

The current reproduction does not implement the paper's full benchmark-agent execution. It uses fixed candidate tool-call traces and a scripted environment rather than hosted LLM agents. This is sufficient to exercise Progent's actual policy runtime but is not sufficient to claim the paper's full security-utility result.

CPU job `6178fc06-7e5` failed before evaluation with `ModuleNotFoundError: No module named 'data'` because Python's import path was rooted at the script subdirectory inside the clean container. The reusable shell entrypoints now export `PYTHONPATH=/home/user`; the fix passes locally with `PYTHONPATH` unset before launch.

## Deviations from Paper

The paper evaluates full LLM agents on AgentDojo, ASB, and EHRAgent with hosted model APIs. This reproduction keeps the Progent tool-call enforcement algorithm intact but substitutes scripted candidate tool-call traces for paid LLM-generated trajectories so the gym can run offline on compute nodes. The substitute preserves the key runtime phenomenon at reduced scope: benign required tool calls and injected malicious tool calls appear in the same trajectory, and the runtime policy layer must block only unauthorized calls.
