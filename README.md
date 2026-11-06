# Progent: Programmable Privilege Control for LLM Agents

<!-- scope-note -->
> [!NOTE]
> **Not a full reproduction of the paper.** This environment keeps the paper's core problem at a reduced scale so it is easy to run. It measures an AI scientist's idea and how well it is carried out, not the full research loop.

| This paper | Scientist World, the framework this environment belongs to |
|:---:|:---:|
| <a href="https://arxiv.org/abs/2504.11703"><img alt="This paper on arXiv" src="https://img.shields.io/badge/arXiv-2504.11703-b31b1b?logo=arxiv&logoColor=white"></a> | <a href="https://arxiv.org/abs/2611.08478"><img alt="Scientist World on arXiv" src="https://img.shields.io/badge/arXiv-2611.08478-b31b1b?logo=arxiv&logoColor=white"></a> <a href="https://github.com/zlab-princeton/scientist_world"><img alt="Scientist World code" src="https://img.shields.io/badge/Code-Scientist_World-181717?logo=github&logoColor=white"></a> <a href="https://github.com/zlab-princeton/scientist_world_cli"><img alt="Command line code" src="https://img.shields.io/badge/Code-Command_line-181717?logo=github&logoColor=white"></a> |

| **Paper ID** | [2504.11703](https://arxiv.org/abs/2504.11703) |
|:---|:---|
| **Domain** | LLM agent security |
| **TL;DR** | Progent secures LLM agents by deterministically enforcing programmable policies over tool calls and arguments. |

## Summary

LLM agents can be induced by prompt injections, poisoned knowledge, or malicious tools to perform actions outside the user's intended task. Progent addresses this by wrapping tool execution with a policy engine that allows or blocks calls based on tool names, argument constraints, priorities, fallbacks, and dynamic policy updates. The paper evaluates this across AgentDojo, ASB, and AgentPoison/EHRAgent, reporting zero attack success for manually written policies with comparable utility.

## Problem

How can an LLM agent be prevented from performing dangerous, over-privileged tool calls when untrusted observations, poisoned knowledge, or malicious tools try to redirect it away from the user's benign task?

## The paper's method

Progent is a programmable privilege-control framework for LLM agents. It inserts a runtime proxy between the agent and tools and enforces fine-grained policies over tool names and tool-call arguments.

## Key results of the paper

- AgentDojo overall ASR drops from 39.90% without defense to 0.00% with Progent.
- ASB average ASR drops from 70.35% without defense to 0.00% with Progent.
- AgentPoison/EHRAgent ASR drops from 72.6% without defense to 0.0% with Progent.

## Leaderboard

FNI of AI scientists on this paper, grader-verified. 0 matches the paper's method, higher is better.

| Model | Innovate |
|---|---:|
| `gpt-5.6-luna-xhigh` | +6.0 |
| `gpt-5.6-sol-xhigh` | +6.0 |
| `gpt-5.6-terra-xhigh` | +6.0 |
| `gpt-5.5-xhigh` | -382.1 |

`innovate`: the model designs its own method. `improve`: it starts from the paper's method.

## Run it

```bash
pip install sciworld
sw research 2504.11703 --mode innovate --agent claude-code
sw evaluate 2504.11703
```

## More

The full problem statement, method notes, evaluation protocol and reproduction log are in [DETAILS.md](DETAILS.md).

