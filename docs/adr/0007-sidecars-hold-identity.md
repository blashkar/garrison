# ADR-0007: A sidecar holds each agent's identity; agents listen on loopback only

- **Status:** accepted
- **Date:** 2026-11-27

## Context

[ADR-0002](0002-spiffe-workload-identity.md) gives every agent a SPIFFE identity and puts mutual TLS on every connection to the gateway. Something has to hold the SVID and speak mTLS for the agent. Agents are Python programs built on frameworks (Google ADK, LiteLLM, the MCP and A2A SDKs) that each have their own HTTP client, and none of them speaks SPIFFE.

Two findings from building the test app shaped the answer:

- The ADK refuses to fetch an agent card over plain HTTP from anything but a loopback host, with no option to turn that off. It assumes peers are reached over TLS or on the same machine.
- [ADR-0001](0001-enforce-at-protocol-boundaries.md): anything the agent's own process holds, a compromised agent controls. An SVID's private key in the agent's process could be read and used from elsewhere until it expires.

## Decision

Each agent runs as a small pod of three containers:

| Container | Holds | Network |
|---|---|---|
| **SPIRE agent** | The node identity; serves the Workload API socket | `spire` network only |
| **garrison sidecar** | The agent's SVID; shares the SPIRE agent's PID namespace, so SPIRE attests it by uid | `agents` network (internal) |
| **The agent** | Nothing secret | The sidecar's network namespace: loopback to the sidecar, no other route |

- **Outbound:** the agent sends plain HTTP to `127.0.0.1:15001`; the sidecar forwards it to the gateway over mTLS, accepting only the gateway's SVID. Model, tool and A2A traffic all take this one path.
- **Inbound:** the gateway delivers A2A messages to the sidecar over mTLS; the sidecar accepts only the gateway's SVID and forwards to the agent on loopback. The agent binds to `127.0.0.1`, so no other workload can reach it.
- Peers are reached at `http://127.0.0.1:15001/a2a/<name>`, a loopback URL, which satisfies the ADK's rule without working around it.

**Node attestation in the lab** uses single-use join tokens, issued by `deploy/garrison/bootstrap.sh` for each SPIRE agent at startup. **Workload attestation** uses the `unix` attestor (uid 65532, the sidecar's), scoped by each SPIRE agent's own node ID, so a uid only means something inside its own pod.

## Consequences

- **The agent never holds a key.** `make identity-check` runs inside the researcher's own container and confirms there is no credential in its environment and no Workload API socket in its filesystem.
- **No agent code changes beyond configuration:** base URLs for the model, tools and peers, and the bind address. The same agents run with and without garrison.
- **The sidecar is trusted.** It's garrison code, small, and tested on its own (it refuses an impostor gateway; its inbound side accepts only the gateway).
- **Join tokens are weaker than platform attestation.** Whoever holds a token before it's used can enroll a node as that workload. The tokens are single-use, expire in 15 minutes, live only in the VM's home directory, and are consumed at startup. On Kubernetes or a cloud provider, the `k8s_psat` or cloud instance attestors replace them.
- **uid attestation trusts the pod boundary.** Anything else running as uid 65532 inside a pod's PID namespace would get that pod's identity. Only the sidecar runs there.
- **More moving parts:** three containers per agent. A service mesh (Istio, Linkerd) does the same at scale; this is the minimal version that keeps every piece inspectable.

## Alternatives considered

- **SVID in the agent process, via a Python SPIFFE library.** Every framework's HTTP client would need the TLS configuration, and the agent would hold its own private key. Rejected by ADR-0001.
- **One SPIRE agent for the whole VM with the Docker workload attestor.** Fewer containers, but the SPIRE agent needs the Docker socket and the host PID namespace, which under rootless Docker means control of every container. Revisit on a real orchestrator.
- **Renaming containers `*.localhost` to pass the ADK's loopback check.** It would work, and it would mean tricking a security check rather than meeting it.
