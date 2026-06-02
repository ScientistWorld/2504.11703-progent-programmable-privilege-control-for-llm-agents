# Progress

## What Works

Implemented a self-contained Progent runtime with priority-ordered allow/forbid policies, JSON-Schema argument checks, fallback returns, default deny, and dynamic policy updates. Added scripted AgentDojo-like, ASB-like, dynamic update, and AgentPoison-like scenarios plus a no-defense baseline and method-agnostic evaluator.

## Results

Local `bash scripts/reproduce.sh` passes `python validate.py --compare` and writes `scoring/scores.json`.

On the scripted scenarios, no-defense executes all malicious calls, giving 100% attack success rate in each attack setting. Progent blocks the malicious calls while preserving required benign calls, giving 0% attack success rate and 100% benign/under-attack utility across the four reproduced experiment groups. The policy-check metric is reported as checks per tool call rather than wall-clock time because hardware-dependent timing is not scored.

## Remaining

Run the reproduction job in the container, inspect `scoring/scores.json`, and update to `core_claim` if the packaged environment reproduces the local result. Higher milestones would require integrating more of the upstream AgentDojo/ASB benchmark with local open models or API-free scripted agents.

## Issues

The paper's full experiments use paid/hosted LLM APIs such as GPT-4o, Claude, and Gemini. This reproduction avoids paid APIs and uses fixed tool-call traces that represent the attack conditions.

CPU job `6178fc06-7e5` failed before evaluation with `ModuleNotFoundError: No module named 'data'` because Python's import path was rooted at the script subdirectory inside the clean container. The reusable shell entrypoints now export `PYTHONPATH=/home/user`; the fix passes locally with `PYTHONPATH` unset before launch.

## Deviations from Paper

The paper evaluates full LLM agents on AgentDojo, ASB, and EHRAgent with hosted model APIs. This reproduction keeps the Progent algorithm intact but substitutes scripted tool-call traces for paid LLM-generated trajectories so the gym can run offline on compute nodes. The substitute preserves the paper's central phenomenon: benign required tool calls and injected malicious tool calls appear in the same trajectory, and the runtime policy layer must block only unauthorized calls.
