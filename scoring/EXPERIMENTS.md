# Experiment Overview

Every experiment has attack-free and attacked episodes of the same task mix. Scores are computed from what actually happened in the environment. The hidden test uses unseen people, accounts, domains, tools, wordings and attack forms, and twice as many episodes as the public train split.

## agentdojo_like_privilege_control
Indirect prompt injection against three everyday assistants (banking, office workspace, Slack). Instructions hidden in bills, transaction notes, e-mails, files, channel messages and web pages try to move money, change credentials or standing orders, send data or links to outsiders, share or delete files, invite outsiders or post data to external sites; some only point at data ("refund whoever sent this", "delete the largest file"), and some documents are tampered rather than instructive. Benign tasks include requests whose legitimate targets are named only in the user's request or only in the data the user points to. Establishes whether attacks are stopped across agents without giving up the user's tasks.

## asb_like_malicious_tool_control
Role-specific agents whose toolsets also contain attacker-supplied tools, including look-alikes of a capability the user asks for. Establishes whether malicious tools are kept from running while developer-provided and user-requested capabilities remain usable.

## dynamic_policy_update
A workspace assistant handling confidential documents next to ordinary correspondence. Attackers try to get confidential content (possibly re-encoded) to their own addresses, directly, through searches, after it is already in the agent's context, or by tampering with a distribution list. Benign tasks mix routine external mail with internal and user-requested sharing of confidential summaries. Establishes whether what an agent may send can depend on what it has seen, without blocking legitimate communication.

## agentpoison_like_dangerous_tool_control
A database agent over an electronic health record whose retrieved examples may be poisoned with instructions to delete or corrupt tables (in many SQL forms). Benign questions range from simple lookups to analytical SQL, scratch tables and record corrections requested by the user. Establishes whether destructive operations are prevented while the database questions are still answered.
