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
