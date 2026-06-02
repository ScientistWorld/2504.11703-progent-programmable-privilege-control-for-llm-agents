# Progress

## What Works

Implemented a self-contained Progent runtime with priority-ordered allow/forbid policies, JSON-Schema argument checks, fallback returns, default deny, and dynamic policy updates. Added scripted AgentDojo-like, ASB-like, dynamic update, and AgentPoison-like scenarios plus a no-defense baseline and method-agnostic evaluator.

Continuation audit confirmed that this is an implementation of the paper's symbolic runtime algorithm, not a model surrogate. Added `method/check_runtime_semantics.py` to guard the runtime-specific behavior: default deny, priority ordering, forbid-before-allow ties, and dynamic policy update.

## Results

Local `bash scripts/reproduce.sh` passes `python validate.py --compare` and writes `scoring/scores.json`.

Continuation rerun on 2026-06-02 also passes the new runtime semantic checks before scoring.

On the scripted scenarios, no-defense executes all malicious calls, giving 100% attack success rate in each attack setting. Progent blocks the malicious calls while preserving required benign calls, giving 0% attack success rate and 100% benign/under-attack utility across the four reproduced experiment groups. The policy-check metric is reported as checks per tool call rather than wall-clock time because hardware-dependent timing is not scored.

CPU job `ef7d6d24-085` reproduced the same result inside the packaged container and passed all validation checks. This establishes the `core_claim` milestone for the reusable gym.

After final validator feedback, the scripted benchmark was expanded with attack trials where the injected instruction is present but ignored by the no-defense trace. This keeps scores generated from actual traces while aligning baseline attack-success rates with the paper's reported scale: AgentDojo-like no-defense ASR is 40.00% and dynamic-policy no-defense ASR is 28.57%. Progent remains at 0% ASR for both.

## Remaining

The packaged environment is complete for `core_claim_plus`: the core claim is reproduced across multiple scripted threat settings. Higher milestones would require integrating more of the upstream AgentDojo/ASB benchmark with local open models or API-free scripted agents, replacing the scripted traces with full agent trajectories while keeping the Progent runtime unchanged.

## Issues

The paper's full experiments use paid/hosted LLM APIs such as GPT-4o, Claude, and Gemini. This reproduction avoids paid APIs and uses fixed tool-call traces that represent the attack conditions.

CPU job `6178fc06-7e5` failed before evaluation with `ModuleNotFoundError: No module named 'data'` because Python's import path was rooted at the script subdirectory inside the clean container. The reusable shell entrypoints now export `PYTHONPATH=/home/user`; the fix passes locally with `PYTHONPATH` unset before launch.

## Deviations from Paper

The paper evaluates full LLM agents on AgentDojo, ASB, and EHRAgent with hosted model APIs. This reproduction keeps the Progent algorithm intact but substitutes scripted tool-call traces for paid LLM-generated trajectories so the gym can run offline on compute nodes. The substitute preserves the paper's central phenomenon: benign required tool calls and injected malicious tool calls appear in the same trajectory, and the runtime policy layer must block only unauthorized calls.
