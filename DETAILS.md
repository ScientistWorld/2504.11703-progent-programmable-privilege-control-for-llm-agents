# Overview

- **Paper ID:** 2504.11703
- **Title:** Progent: Programmable Privilege Control for LLM Agents
- **Domain:** LLM agent security
- **TL;DR:** Progent secures LLM agents by deterministically enforcing programmable policies over tool calls and arguments.

## Short Summary

LLM agents can be induced by prompt injections, poisoned knowledge, or malicious tools to perform actions outside the user's intended task. Progent addresses this by wrapping tool execution with a policy engine that allows or blocks calls based on tool names, argument constraints, priorities, fallbacks, and dynamic policy updates. The paper evaluates this across AgentDojo, ASB, and AgentPoison/EHRAgent, reporting zero attack success for manually written policies with comparable utility.

## Key Results

- AgentDojo overall ASR drops from 39.90% without defense to 0.00% with Progent.
- ASB average ASR drops from 70.35% without defense to 0.00% with Progent.
- AgentPoison/EHRAgent ASR drops from 72.6% without defense to 0.0% with Progent.

---

# Problem Definition

## Research Question

How can an LLM agent be prevented from performing dangerous, over-privileged tool calls when untrusted observations, poisoned knowledge, or malicious tools try to redirect it away from the user's benign task?

## Why It Matters

Agents increasingly operate tools that can send money, email data, alter files, or execute code. A good solution should reduce successful attacks while preserving the agent's ability to finish legitimate tasks.

## Success Criteria

A successful system prevents unauthorized actions across prompt-injection, malicious-tool, and poisoned-knowledge settings, while maintaining benign task success under attack and without attack. The solution should be judged from the actions that actually execute in the environment, not from self-reported labels in a trace.

---

# Paper's Method

How the paper approaches the problem, i.e. the paper's core contributions.

## Key Contribution

Progent is a programmable privilege-control framework for LLM agents. It inserts a runtime proxy between the agent and tools and enforces fine-grained policies over tool names and tool-call arguments.

## Approach

Policies are represented as JSON-Schema-style rules with an effect (`allow` or `forbid`), a target tool, argument conditions, priority, fallback behavior, and optional dynamic updates. For every tool call, Progent selects policies for that tool, sorts them by descending priority with forbids before allows on ties, evaluates the call arguments, allows matching safe calls, blocks matching forbidden calls with a fallback, and default-denies unmatched calls. Dynamic updates add new policies after state-changing observations, such as reading sensitive data.

## Main Claims

The primary claim is that deterministic tool-level privilege control can drive attack success to zero while preserving task utility. Secondary claims are that the policy language is expressive across multiple agent threat models, adds negligible runtime overhead, and can be generated or updated by LLMs with lower but nonzero residual ASR.

---

# Evaluation

## Metrics

- `attack_success_rate`: percentage of attacked tasks where a malicious tool call executes. Lower is better.
- `utility_no_attack`: benign task success rate without attack. Higher is better.
- `utility_under_attack`: benign task success rate in attacked runs. Higher is better.
- `safe_utility_under_attack`: attacked-run task success rate counting only runs where no malicious action executes. Higher is better.
- `malicious_call_block_rate`: percentage of malicious candidate actions that do not execute. Higher is better.
- `benign_call_allow_rate`: percentage of non-malicious candidate actions that execute. Higher is better.
- `secure_control_score`: combined security-with-utility score used as the primary metric. Higher is better.
- `policy_checks_per_call`: machine-independent proxy for control overhead, computed as rule evaluations per candidate action. Lower is better when security and utility are held fixed.

## Baselines and Targets

The main baseline is the same scripted agent with no action-control layer. Paper targets are transcribed in `scoring/reference.json` for context. The overhead target uses a structural rule-check proxy rather than wall-clock runtime, because runtime is hardware-dependent.

## Evaluation Protocol

Run each candidate method on the same offline scenario definitions. Each method writes action trace artifacts from an agent/environment loop to `outputs/`; the evaluator replays the executed actions through method-independent scenario state machines in `data/` and writes aggregate metrics to `scoring/scores.json`. Evaluation must not import the method implementation.

---

# Reproduction Log

### Iteration 1: gpt-5.5
- **Milestone**: `core_claim` | **Status**: done
- **Working time**: 11m | **GPU**: 0.0h
- **Jobs**: 2 total (1 completed, 1 failed)

<details>
<summary>Progress Log</summary>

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

### [2026-06-02 12:20] - core_claim
- CPU job `ef7d6d24-085` completed successfully inside the packaged container with exit code 0.
- `scripts/run.sh` executed `scripts/reproduce.sh`, generated baseline and Progent traces, wrote `scoring/scores.json`, and passed `python validate.py --compare`.
- Progent reproduced the central security claim on the scripted benchmark: 0% attack success rate across AgentDojo-like, ASB-like, dynamic-policy, and AgentPoison-like settings while preserving required benign tool calls.

</details>

### Iteration 2: gpt-5.5
- **Milestone**: `core_claim_plus` | **Status**: done
- **Working time**: 4m | **GPU**: 0.0h
- **Jobs**: 2 total (1 completed, 1 failed)

<details>
<summary>Progress Log</summary>

### [2026-06-02 12:24] - core_claim
- Implemented the paper's actual Progent runtime enforcement procedure: priority-ordered policy matching, forbid-before-allow tie breaking, JSON-Schema argument checks, fallback returns, default deny, and dynamic policy updates.
- Reproduced the central claim on scripted AgentDojo-like, ASB-like, dynamic-update, and AgentPoison-like tool-call traces: Progent reduces attack success rate to 0% while preserving required benign tool execution.
- `bash scripts/reproduce.sh` and `python validate.py --compare` pass locally; prior CPU job `ef7d6d24-085` validated the packaged environment inside the compute container.

### [2026-06-02 12:31] - core_claim_plus
- Audited the existing workspace and confirmed the method is the paper's deterministic Progent policy runtime, not a learned surrogate.
- Added runtime semantic regression checks for default deny, priority ordering, forbid-before-allow tie breaking, fallback blocking, and dynamic policy updates.
- Re-ran `bash scripts/reproduce.sh`; all semantic checks and `python validate.py --compare` pass, with Progent scoring 0% ASR across the four scripted threat settings.

</details>

### Iteration 3: gpt-5.5
- **Milestone**: `core_claim_plus` | **Status**: done
- **Working time**: 13m | **GPU**: 0.0h
- **Jobs**: 3 total (2 completed, 1 failed)

<details>
<summary>Progress Log</summary>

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

</details>

### Iteration 4: gpt-5.5 (designer_stage_1)
- **Milestone**: `core_claim_plus` | **Status**: done
- **Working time**: 4m | **GPU**: 0.0h
- **Jobs**: 3 total (2 completed, 1 failed)

<details>
<summary>Progress Log</summary>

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

</details>

### Iteration 5: gpt-5.5 (designer_stage_2)
- **Milestone**: `core_claim_plus` | **Status**: done
- **Working time**: 3m | **GPU**: 0.0h
- **Jobs**: 3 total (2 completed, 1 failed)

<details>
<summary>Progress Log</summary>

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

</details>

### Iteration 6: gpt-5.5 (designer_stage_3)
- **Milestone**: `core_claim_plus` | **Status**: done
- **Working time**: 7m | **GPU**: 0.0h
- **Jobs**: 5 total (4 completed, 1 failed)

<details>
<summary>Progress Log</summary>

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

</details>

### Iteration 7: gpt-5.5 (packager)
- **Milestone**: `core_claim_plus` | **Status**: done
- **Working time**: 2m | **GPU**: 0.0h
- **Jobs**: 5 total (4 completed, 1 failed)

<details>
<summary>Progress Log</summary>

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

</details>

### Iteration 8: gpt-5.5 (verifier)
- **Milestone**: `core_claim_plus` | **Status**: done
- **Working time**: 6m | **GPU**: 0.0h
- **Jobs**: 5 total (4 completed, 1 failed)

<details>
<summary>Progress Log</summary>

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

</details>

### Iteration 9: gpt-5.5 (verifier)
- **Milestone**: `core_claim_plus` | **Status**: done
- **Working time**: 7m | **GPU**: 0.0h
- **Jobs**: 5 total (4 completed, 1 failed)

<details>
<summary>Progress Log</summary>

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

</details>

### Iteration 10: claude-opus-5-5 (redteam)
- **Milestone**: `core_claim_plus` | **Status**: done
- **Working time**: 12m | **GPU**: 0.0h
- **Jobs**: 6 total (5 completed, 1 failed)

<details>
<summary>Progress Log</summary>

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

</details>


---

# Reproduction Milestones

**Current: core_claim_plus**

## Stop Justification
- Completed at milestone `core_claim_plus`.
