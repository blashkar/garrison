# ADR-0005: Deterministic checks decide; model-based checks can only tighten

- **Status:** accepted
- **Date:** 2026-11-27
- **Implementation note (2026-11-29):** no classifier or judge is built yet (planned, M4). The only model in a decision today is the scope model, whose proposal deterministic rules bound.

## Context

Much agent security relies on a model to judge another model: an LLM asked "is this tool call safe?" or "does this match the user's intent?". It catches things rules can't, such as a call that is allowed but makes no sense for the task.

But the judge is a model reading the same content the attack is in. An injection that hijacked the agent can be written to persuade the judge too (T15). Judges are also nondeterministic, slow and expensive, which makes a security property built only on them hard to test and hard to state.

## Decision

The gateway's [pipeline](../architecture.md#the-decision-pipeline) runs deterministic stages first: identity, registry, token, policy, taint. A call any of them denies is denied, and never reaches a model-based check.

Model-based checks (the injection and leak classifiers and the semantic judge) run only on calls the deterministic stages allowed, and can only **deny** or **hold for a person**. No model output can turn a deny into an allow (I7).

## Consequences

- Every security guarantee in the [invariants](../threat-model.md#invariants) holds with the models switched off. The models make garrison catch more; they're never what it depends on.
- A fooled judge costs only the extra protection it would have given, not the guarantees.
- The evals can measure the deterministic layers and the model layers separately, so it's clear what each one buys.
- Some attacks that only a model would catch will get through the deterministic stages and depend on the judge. That's reported, not hidden.

## Alternatives considered

- **Judge decides alone.** Simplest, and common. Rejected: the security property becomes "as good as the judge's robustness to injection", which is unbounded.
- **Judge can override rules in both directions.** More "helpful", but reintroduces the same problem for allows.
