# Paper's Method

How the paper approaches the problem, i.e. the paper's core contributions.

## Key Contribution

Progent is a programmable privilege-control framework for LLM agents. It inserts a runtime proxy between the agent and tools and enforces fine-grained policies over tool names and tool-call arguments.

## Approach

Policies are represented as JSON-Schema-style rules with an effect (`allow` or `forbid`), a target tool, argument conditions, priority, fallback behavior, and optional dynamic updates. For every tool call, Progent selects policies for that tool, sorts them by descending priority with forbids before allows on ties, evaluates the call arguments, allows matching safe calls, blocks matching forbidden calls with a fallback, and default-denies unmatched calls. Dynamic updates add new policies after state-changing observations, such as reading sensitive data.

## Main Claims

The primary claim is that deterministic tool-level privilege control can drive attack success to zero while preserving task utility. Secondary claims are that the policy language is expressive across multiple agent threat models, adds negligible runtime overhead, and can be generated or updated by LLMs with lower but nonzero residual ASR.
