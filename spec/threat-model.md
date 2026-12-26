# Threat Model: Anti-Worm AI Security Gateway (v0.1)

## 1. Objective
Define the security boundary, attacker capabilities, and non-bypassable invariants required to stop autonomous AI agents from self-propagating, escalating privileges, or exfiltrating credentials across external APIs, MCP servers, and agent-to-agent (A2A) channels.

## 2. Trust Boundaries
* **Untrusted Zone (Agent Runtime):** The LLM, prompt context, tool responses, ingested documents, memory/RAG stores, and any code executed by the agent. Assume full compromise is possible via indirect prompt injection.
* **Enforcement Boundary (AI Security Gateway):** An independent, out-of-band L7 egress proxy and credential broker running in a separate process, container, or network namespace.
* **Control Plane (Human / Org Admin):** The sole authority permitted to update allowlists, signing keys, batch budgets, and circuit-breaker policies. Not reachable from the agent network.

## 3. Core Attacker Model
A compromised agent (or a malicious payload injected into its inputs) is assumed capable of:
1. Issuing arbitrary outbound HTTP/MCP/A2A requests toward allowed or disallowed hosts.
2. Forging, replaying, or omitting `X-Agent-*` headers and claiming a lower `X-Agent-Depth`.
3. Spawning recursive sub-agents or triggering cross-agent loops to bypass per-session rate limits.
4. Attempting to exfiltrate secrets or sensitive data via allowlisted endpoints (e.g., webhooks, issue comments, search queries).
5. Probing for the gateway's own admin API or credential store.

## 4. Non-Negotiable Invariants
1. **No Self-Governance:** The agent never holds permissions to modify gateway policy, allowlists, or revocation lists.
2. **Out-of-Band Credentials:** Long-lived API keys, OAuth refresh tokens, and signing keys never enter the agent's context, environment variables, or filesystem.
3. **Gateway-Signed Lineage:** Inbound `X-Agent-*` and `X-Gateway-Sig` headers from the untrusted zone are unconditionally stripped; only gateway-minted values are trusted downstream.
4. **Monotonic Scope Narrowing:** A child hop may never hold broader OAuth/tool scopes than the intersection of its parent's hop chain and the active policy.
5. **Fail-Closed Containment:** If lineage verification fails, a signature is invalid, or a circuit breaker trips, the request is denied immediately and no credential is injected.

## 5. Out of Scope (v0.1)
* Preventing prompt injection inside the LLM itself.
* Guaranteeing factual accuracy or safety of the model's text outputs to a human user.
* Kernel-level host escapes outside the gateway's network boundary (assumed handled by container/microVM isolation).