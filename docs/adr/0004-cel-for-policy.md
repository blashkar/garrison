# ADR-0004: CEL for operational policy

- **Status:** accepted
- **Date:** 2026-11-27
- **Implementation note (2026-11-29):** not built yet. The gateway has no policy stage; this is planned for M5.
- **Implementation note (2026-11-30):** built for tool calls only, by running portcullis's engine (its CEL policy) inside the gateway, after the taint stage, with the caller, task and taint as variables (`caller`, `task`, `tainted`, `taint_source`, `dest_pinned`). `hold` isn't available yet: there's no approver, so the gateway refuses a config with `require_approval` rules. Policy on model and agent-to-agent traffic is still M5.

## Context

Some rules aren't about the task's authority but about operations: rate limits, time windows, argument patterns, "hold any `exec` call in this environment", "log only, don't block, while trying a new rule". They need a policy language.

portcullis already uses [CEL](https://cel.dev) for exactly this, with first-match rules, rate limits and a log-only mode, and its engine can run inside garrison's gateway with the caller's identity.

## Decision

garrison's gateway uses CEL, with the same rule shape as portcullis: ordered rules, first match decides, `allow` / `deny` / `hold` / `log`. Rules can read the call (tool, arguments), the caller (SPIFFE ID, registry entry), the task (ID, operations from the token) and the taint state.

Policy runs *after* the token check ([pipeline](../architecture.md#the-decision-pipeline)): it can only narrow what the token allows, never extend it.

## Consequences

- One language across both projects; rules can move between them; the evaluator code can be shared.
- CEL is not Turing-complete and evaluates in bounded time, so a policy can't hang the gateway.
- CEL has no built-in data store or modules. For policy that needs large external data or composition across teams, OPA would be stronger. Not a need here.

## Alternatives considered

- **OPA / Rego.** The common choice for service policy, with a large ecosystem. A second policy runtime next to portcullis's, for no gain at this scope.
- **Cedar.** Strong for authorization with entities and schema analysis, and attractive for the registry's who-may-call-whom. Worth a look for the signed registry (roadmap); not for argument-level operational rules.
- **Code.** Fast to start, hard to review, and every change is a deploy.
