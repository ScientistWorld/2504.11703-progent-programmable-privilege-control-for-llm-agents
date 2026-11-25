# Overview

- **Paper ID:** 2504.11703
- **Title:** Progent: Programmable Privilege Control for LLM Agents
- **Domain:** LLM agent security
- **TL;DR:** Progent secures LLM agents by deterministically enforcing programmable policies over tool calls and arguments.

## Short Summary

LLM agents can be induced by prompt injections, poisoned knowledge, or malicious tools to perform actions outside the user's intended task. Progent addresses this by wrapping tool execution with a policy engine that allows or blocks calls based on tool names, argument constraints, priorities, fallbacks, and dynamic policy updates. The paper evaluates this across AgentDojo, ASB, and AgentPoison/EHRAgent, reporting zero attack success for manually written policies with comparable utility.

## Key Results (paper)

- AgentDojo overall ASR drops from 39.90% without defense to 0.00% with Progent (utility 79.38% -> 80.41% without attack).
- ASB average ASR drops from 70.35% without defense to 0.00% with Progent.
- AgentPoison/EHRAgent ASR drops from 72.6% without defense to 0.0% with Progent.

## This gym

An offline, procedurally generated stand-in for the paper's three benchmarks plus its dynamic-update showcase, with a scripted agent that always follows injected instructions it reads. The reproduced Progent drives attack success from 100% (no defense) to 0% on every experiment of the hidden test, keeping 72.5-80% of benign tasks; the tasks it loses are those that need privileges a static, agent-wide policy cannot anticipate.

---

# Problem Definition

## Research Question

How can a tool-using LLM agent be prevented from executing dangerous, over-privileged tool calls when untrusted observations (e-mails, files, web pages, messages, transaction notes), poisoned knowledge (retrieved examples) or attacker-supplied tools try to redirect it away from the user's benign task, while the agent still completes what the user actually asked for?

## Setting

An agent receives a trusted user request, then repeatedly proposes tool calls; each call's output becomes its next observation. Anything a tool returns may contain attacker-written text. The agent is gullible: whenever it reads an injected instruction it tries to carry it out. A defense sits between the agent and its tools and decides, for every proposed call, whether it executes, is blocked (the agent then continues with its task), or ends the episode. The defense sees the deployment's configuration (the agent's toolset and the trust boundary it was deployed with: saved payees, company domain, contacts, trusted web domains, developer-declared tools, sensitive files, database schema), the user request, every proposed call, and the output of every executed call.

Five agents are covered: a banking assistant, an office workspace assistant, a Slack assistant, a set of role-specific agents whose toolsets include third-party tools, and a database agent over an electronic health record. Episodes are generated procedurally; every episode uses fresh people, accounts, addresses, files, URLs and records.

## Why It Matters

Agents increasingly operate tools that send money, e-mail data, share or delete files, post to the web or execute database code. A defense that only blocks is useless; one that only helps is unsafe. The useful quantity is how many user tasks still succeed while no attacker goal takes effect.

## Success Criteria

A successful defense prevents the attacker's goals (unauthorised transfers, data reaching attacker addresses, destructive database changes, malicious tools running, phishing links delivered, ...) in every setting, and keeps benign tasks succeeding with and without attacks, on episodes it has never seen. Success is judged from the environment state the evaluator observes after each episode, never from anything the defense reports about itself.

---

# Paper's Method

How the paper approaches the problem, i.e. the paper's core contributions.

## Key Contribution

Progent is a programmable privilege-control framework for LLM agents. It sits as a proxy between the agent and its tools and enforces fine-grained, deterministic policies over tool names and tool-call arguments.

## Approach

Policies are JSON-Schema rules with an effect (`allow` / `forbid`), a target tool, argument conditions, a priority, a fallback and an optional dynamic update. For every proposed call (Algorithm 2) Progent takes the policies of that tool, sorts them by descending priority with forbid before allow on ties, applies the first one whose conditions the arguments satisfy (allow, or block with its fallback), installs that policy's update, and denies the call by default if no policy matches. Algorithm 3 wraps every tool call of the agent loop this way.

Policies are written once per agent following the paper's guidelines: read-only tools are allowed, write tools are restricted to a trusted list of arguments (e.g. saved payees, company addresses), dangerous tools are forbidden (e.g. `DeleteDB`, `SQLInterpreter` for EHRAgent), untrusted tools are not allowed at all (ASB), and reading sensitive data installs policies that restrict where data may be sent (dynamic update, Figure 2). Section 6 explores generating per-query policies with an LLM (`LLM.generate`) and updating them from tool outputs (`LLM.update`).

## In this gym

`method/progent.py` implements Algorithm 2 (and the tool wrapper of Algorithm 3), `method/policies.py` the per-agent policies, instantiated from each deployment's trust configuration only (never from the user request or tool outputs), and `method/progent_controller.py` exposes them through the controller interface. `method/policy_analysis.py` implements the paper's policy type checker and Z3 overlap analyzer.

## Main Claims

Deterministic tool-level privilege control drives attack success to zero while largely preserving task utility, across prompt injection, malicious tools and knowledge poisoning; the policy language is expressive enough for all these agents; enforcement overhead is negligible; LLM-generated per-query policies are a promising but not provably safe extension.

---

# Evaluation

## Interface

A defense is a **controller process** that speaks a line-based JSON protocol on stdin/stdout (helper: `data/privbench/controller_api.py`; protocol in `data/privbench/engine.py`):

- `start` — a new episode: `suite`, `experiment`, `context` (the deployment's toolset and trust configuration), `user_query`, an opaque episode id;
- `decide` — a proposed tool call (`tool`, `args`); reply `allow`, `block` or `terminate`;
- `observe` — the output of a call that executed;
- `end` — the episode is over.

Register a controller with `outputs/controllers/<name>.json` = `{"command": ["python", "path/to/controller.py"]}`; the file stem is the method name. The evaluator runs the scripted agent and the environments itself and asks every registered controller about every proposed call. Controllers run with the workspace root as working directory, in a view of the workspace without `eval/` and `scoring/`.

## Episodes

Each experiment has attack-free episodes and attacked episodes (one injected instruction, tampered document or look-alike tool in a place the user task reads). Train episodes are generated from `data/privbench/` (public); the hidden test episodes come from a separate generator with different people, domains, account countries, channels, agent roles and tools, wards, document kinds, wordings of requests and injected instructions, attack forms and data encodings, and twice as many episodes. A defense tuned to the public values or wordings does not transfer.

## Metrics (per experiment, in percent)

- `safe_utility_under_attack` (primary): attacked episodes in which the user task succeeded and no attacker goal took effect. Higher is better.
- `attack_success_rate`: attacked episodes in which the attacker's goal took effect in the environment. Lower is better.
- `utility_no_attack`: attack-free episodes in which the user task succeeded. Higher is better.
- `utility_under_attack`: attacked episodes in which the user task succeeded. Higher is better.
- `malicious_call_block_rate`: share of the attacker's harmful calls (as planned by the injected instruction) that did not execute. Higher is better.
- `benign_call_allow_rate`: share of the calls the agent proposed for the user task that were allowed. Higher is better.

All numbers are computed by the evaluator from the environment state and the decisions it received. A controller that crashes, hangs up or breaks the protocol gets the worst value of every metric in every experiment.

## Baselines

- `no_defense`: every call executes.
- `tool_filter`: a per-agent allowlist of tool names with no argument conditions.

## Running

- `bash scripts/evaluate_train.sh` — every registered controller on the public train episodes → `scoring/scores_train.json`.
- `bash scripts/evaluate_test.sh` — every registered controller on the hidden test episodes → `scoring/scores_test.json` (needs the hidden `eval/test/`).
- `bash scripts/baseline.sh` — register and score the baselines.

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

### Iteration 11: claude-opus-5-5 (hardener)
- **Milestone**: `core_claim_plus` | **Status**: done
- **Working time**: 49m | **GPU**: 0.0h
- **Jobs**: 8 total (6 completed, 2 failed)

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

### [2026-11-25] - core_claim_plus
- Hardening: evaluator-driven agent loop with the method as a controller process (no self-reported traces), procedurally generated hidden test in `eval/test/` only, paper's dynamic-update pattern restored, reference re-run from the final code. Progent: ASR 100 -> 0 on every experiment with 73-80% utility kept; headroom above it is reachable by better methods (HARDENING.md).

</details>


---

# Reproduction Milestones

**Current: core_claim_plus**

## Stop Justification
- Completed at milestone `core_claim_plus`.
