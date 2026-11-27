# ADR-0003: Task tokens are Biscuits, minted before untrusted data is read, and only narrow

- **Status:** accepted
- **Date:** 2026-11-27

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

## Alternatives considered

- **JWTs plus OAuth 2.0 Token Exchange ([RFC 8693](https://www.rfc-editor.org/rfc/rfc8693)).** The standard path, with `act` claims for delegation chains. But every delegation is a round trip to the issuer, and narrowing is enforced by the issuer's logic, not by the token format. Worth revisiting for interop with enterprise identity providers.
- **Macaroons.** Same attenuation idea, but HMAC-based: verifying needs the root secret, so every verifier holds a key that can mint tokens. Biscuit verifies with a public key.
- **No tokens, policy on identity alone.** Can't express "this task, this recipient", and can't stop the confused deputy (T06).
