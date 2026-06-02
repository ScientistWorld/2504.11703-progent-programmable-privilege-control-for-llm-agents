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
