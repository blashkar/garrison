# ADR-0001: Enforce at protocol boundaries, not in framework hooks

- **Status:** accepted
- **Date:** 2026-11-27
- **Implementation note (2026-11-29):** every agent in the lab uses Google ADK; a second framework isn't in the lab yet. Taint is tracked from tool results and A2A messages, not from model traffic. The model route passes requests through to the model API as they are.

## Context

Every major agent framework offers hooks for security checks: Google ADK's before/after tool and model callbacks, the Claude Agent SDK's hooks, LangGraph's interrupts. Checking there is easy and has full access to the agent's state.

But the [threat model](../threat-model.md#adversaries) assumes any agent may be fully attacker-controlled (A2). A hook runs in the agent's process, with the agent's permissions, configured by the agent's code. Whoever controls the agent controls the hook: they can skip it, change its config, or call the model API directly with the same key the agent uses.

## Decision

All enforcement happens in a separate process, the gateway, at the protocols agents already speak: A2A between agents, OpenAI- and Anthropic-compatible HTTP to models, MCP to tools. Agents reach nothing except through it (I1) and hold no credentials that would let them go around it (I3).

Agents don't import a garrison library. An agent needs only to be configured with the gateway as its model base URL, tool endpoint and A2A peer, and to present its SVID.

## Consequences

- **Works with any framework.** The plan is to run agents from two frameworks side by side to show it; the lab uses ADK only so far.
- **The gateway sees only what crosses the wire.** It can't see an agent's internal plan, only its requests. That's why taint is tracked from the traffic the gateway does see (tool results and A2A messages) ([architecture](../architecture.md#data-origin-tracking)), and why tokens travel with requests.
- **The gateway is in the path of every call**, so it adds latency and is a single point of failure. Fail-closed (I8) makes the second a safety property rather than a risk, at the cost of availability.
- Framework hooks are still useful for *usability*: an agent can check a call before making it and give the model a better error. They are never relied on for security.

## Alternatives considered

- **Framework hooks only.** Rejected: bypassable by the adversary the system is designed for.
- **A garrison SDK linked into agents.** Same problem, plus a per-framework port.
- **eBPF or kernel-level interception.** Sees everything, understands nothing: it would need to reparse every protocol, and it doesn't make the policy questions easier. A protocol-aware proxy is the right level.
