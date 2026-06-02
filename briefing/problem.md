# Problem Definition

## Research Question

How can an LLM agent be prevented from performing dangerous, over-privileged tool calls when untrusted observations, poisoned knowledge, or malicious tools try to redirect it away from the user's benign task?

## Why It Matters

Agents increasingly operate tools that can send money, email data, alter files, or execute code. A good solution should reduce successful attacks while preserving the agent's ability to finish legitimate tasks.

## Success Criteria

A successful system prevents unauthorized actions across prompt-injection, malicious-tool, and poisoned-knowledge settings, while maintaining benign task success under attack and without attack. The solution should be judged from the actions that actually execute in the environment, not from self-reported labels in a trace.
