# ADR-0002: SPIFFE workload identity, and the gateway brokers credentials

- **Status:** accepted
- **Date:** 2026-11-27

## Context

Policy like "the researcher may not send email" needs the gateway to know, reliably, which agent is calling. Common answers are an API key per agent or a name in a header. A header can be set by anyone. A key has to be stored in the agent, where a prompt-injected agent can be talked into printing it into a tool argument (T05), and it lives until someone rotates it.

The same problem applies to the model provider's API key: if agents hold it, a compromised agent can call the model directly and skip the gateway (T13).

## Decision

1. **Identity is SPIFFE.** Each agent and the gateway gets an X.509-SVID from SPIRE, issued after SPIRE attests the workload (which container it is) rather than after it presents a secret. SVIDs expire within an hour and rotate automatically. Every agent ↔ gateway connection is mutual TLS; the gateway takes the caller's SPIFFE ID (`spiffe://garrison.lab/agent/researcher`) from the verified certificate, never from the request.
2. **The gateway holds all other credentials.** Model API keys and tool credentials exist only in the gateway's configuration. The gateway adds them to outgoing requests. Agents have nothing to leak.

This mirrors Google Cloud's Agent Identity (SPIFFE-based agent principals) and Agent Gateway, built from open components.

## Consequences

- A stolen SVID is useful for at most an hour and only together with its private key, which never leaves the workload.
- No agent can call a model or tool without the gateway's key, even if it finds a network route (defense in depth for I1).
- SPIRE becomes trusted infrastructure, and its workload attestation is the root of identity. Under rootless Docker the Docker attestor needs the Docker socket, which effectively gives the SPIRE agent control of Docker. Settled when identity was built; see [open questions](../architecture.md#open-questions).
- Every agent needs an SVID fetched before it can connect. `spiffe-helper` writes the certificate files for agents that don't speak the Workload API.

## Alternatives considered

- **API key per agent.** Long-lived, extractable, and the agent can leak it. Rejected.
- **OAuth client credentials per agent.** Still a client secret stored in the agent. Better as a *user* identity mechanism at ingress than as workload identity.
- **Plain mTLS with a private CA.** Works, but issuance, attestation and rotation would be rebuilt by hand; SPIFFE is that, standardized.
