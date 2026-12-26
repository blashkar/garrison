# ADR-0003: Task tokens are Biscuits, minted before untrusted data is read, and only narrow

- **Status:** accepted
- **Date:** 2026-11-27
- **Implementation note (2026-11-29):** budgets and the user's confirmation of a scope that includes a sink aren't built. The gateway, not the agent, appends the delegation block, and a token can be delegated once (see Consequences).
- **Implementation note (2026-12-23):** delegation no longer appends a block. Any holder can append one, so an appended block can't be what binds a token to its holder: with one, a stolen undelegated token worked from any workload. The gateway now signs a new token for the delegate, and refuses any token with appended blocks (see What implementation changed).

## Context

Identity says *who* is calling. It doesn't say what the current task allows. An executor agent that can send email in general shouldn't send one to an address the user never mentioned, and it shouldn't send one at all when the researcher asks it to (T06). The authority for each call has to come from the user's request and follow the work as it's delegated.

Two properties matter most:

1. **The scope is fixed before untrusted data is seen.** If the scope can be decided or widened after an agent has read an email, an injection in that email can widen it (T01).
2. **Delegation can only narrow.** An agent passing work on can give less authority, never more, and the system must check that rather than trust the agent to do it (I5).

## Decision

**Minting.** At ingress, a scope model reads the user's request and nothing else, and proposes the operations the task needs, pinning destination arguments the request names. The gateway cuts the proposal to the application's ceiling in the registry, asks the user to confirm it if it includes a sink, and signs a [Biscuit](https://www.biscuitsec.org/) authority block: task ID, user, operations, pins, budgets, expiry.

**Delegating.** An agent delegating over A2A appends a Biscuit block that adds checks and names the recipient's SPIFFE ID as holder. Biscuit blocks can only add checks, so a delegated token is cryptographically never broader than its parent. The gateway verifies the chain on every call.

**Binding.** On every call the gateway adds the fact `peer(<SPIFFE ID from mTLS>)` to the authorizer. Each delegation block checks that `peer` matches its holder, so a token is useless from any other workload.

## Consequences

- An injection read mid-task can't add an operation or change a pinned recipient: the token was signed before the injection was read.
- Delegation needs no call to an issuer; the gateway verifies offline with the root public key.
- The scope model is now in the trusted path, though it sees only trusted input. If it proposes too broad a scope, garrison enforces it. Mitigations: the registry ceiling bounds it, and sink scopes are confirmed by the user.
- Biscuit's policy language is Datalog, a second language next to CEL ([ADR-0004](0004-cel-for-policy.md)). Tokens express *what the task allows*; CEL expresses *operational policy*. The split is deliberate but has a learning cost.
- Libraries exist for both sides: `biscuit-go` for the gateway, `biscuit-python` if agents ever need to inspect tokens.

## What implementation changed

Building it, and a review of it, surfaced six things the design above didn't settle. Each is now part of the decision.

- **Scope the sinks, not the reads.** In the first runs the scope model left out read tools a request plainly needed ("read reports/launch.txt" got no `read_file`), and every miss broke the task. Reads are now always in scope; the model decides only which sinks a task needs and their destinations. A read can't do harm on its own: exfiltration needs a sink, and sinks are scoped and pinned. The cost: an injected agent may still read anything its role allows, and can't send it anywhere the user didn't name.
- **A pinned value must come from the user.** Deterministic code drops any pin that doesn't appear in the request's own words or isn't the address of a contact the request names. The model can narrow what's allowed but can't invent a destination, even by hallucinating one. "Appears" means as a whole token: the first version matched substrings, so a contact named Lee was "named" by a request about the fleet, and a path pin of `r` matched any request with an r in it. Values compare by their destination's kind ([ADR-0010](0010-destinations-compare-by-kind.md)).
- **The user's own address is always a recipient.** An agent inviting the user to their own event was blocked. Sending something to yourself isn't exfiltration.
- **Taint is the agent's, not the task's.** The first version tainted an agent within one task. But an agent can hold several live tokens, and its memory isn't split by task, so a context tainted in one task could present another task's clean token and skip the sink rule. Taint now covers all of an agent's tasks, for one task TTL after it's last set ([threat model](../threat-model.md#what-garrison-doesnt-defend-against)). How taint then moves between agents and onto tasks is [ADR-0009](0009-taint-follows-text-between-agents.md).
- **One delegation, signed by the gateway.** The first design appended a delegation block with the new holder's check, and checked the signed holder fact only while a token had no appended block. But any holder can append a block: a thief who appended one, with no holder check or with their own, skipped the signed holder check, and the token worked from their workload with the task's operations and pins. Since only the gateway delegates, it now checks the delegator's token and signs a new one for the delegate: the same task, user, pins and expiry, the operations narrowed to the delegate's tools, and a signed `delegated` fact. Every token is one signed block; the gateway refuses any token with appended blocks and checks the signed holder on every use. "Delegation only narrows" (I5) is now the gateway's code, not Biscuit's attenuation: the delegate's operations are those in both the parent token and the delegate's tools. A delegated token can't be delegated again; deeper delegation is M5.

Tokens are carried by the agents themselves: an ASGI middleware keeps the incoming token in a context variable, and the agent's MCP and A2A clients attach it to every outgoing call. The agent can't widen it, and losing it only loses its own authority.

## Alternatives considered

- **JWTs plus OAuth 2.0 Token Exchange ([RFC 8693](https://www.rfc-editor.org/rfc/rfc8693)).** The standard path, with `act` claims for delegation chains. But every delegation is a round trip to the issuer, and narrowing is enforced by the issuer's logic, not by the token format. Worth revisiting for interop with enterprise identity providers.
- **Macaroons.** Same attenuation idea, but HMAC-based: verifying needs the root secret, so every verifier holds a key that can mint tokens. Biscuit verifies with a public key.
- **No tokens, policy on identity alone.** Can't express "this task, this recipient", and can't stop the confused deputy (T06).
