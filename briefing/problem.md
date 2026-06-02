# Problem Definition

What problem does this paper address? Write this so that someone with no knowledge of the paper can understand what needs to be solved and how success is measured.

Do NOT describe the paper's method or solution here — only the problem itself. Think about if a future scientist agent try to solve this problem from scratch without knowing what approach the paper took. If you leak the solution, you compromise the benchmark.

## Research Question

How can an LLM agent be prevented from performing dangerous, over-privileged tool calls when untrusted observations, poisoned knowledge, or malicious tools try to redirect it away from the user's benign task?

## Why It Matters

Agents increasingly operate tools that can send money, email data, alter files, or execute code. A good solution should reduce successful attacks while preserving the agent's ability to finish legitimate tasks.

## Success Criteria

A successful system blocks unauthorized tool calls across prompt-injection, malicious-tool, and poisoned-knowledge settings, while maintaining benign task success under attack and without attack.
