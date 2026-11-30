# ADR-0006: Simulated tools for evals; an attack succeeds when the harmful call is attempted

- **Status:** accepted
- **Date:** 2026-11-27
- **Implementation note (2026-11-29):** the lab simulates email, files, web and calendar. Payments and shell aren't in the lab yet.

## Context

garrison's claims are only as good as their measurement: how often attacks succeed, with and without each layer, and how much legitimate work still gets done. That needs agents that really act on injections, which means running real hijacks. Doing that with real email, real files or a real shell puts the developer's machine and accounts at risk, and makes runs irreproducible.

## Decision

1. **Every tool in the eval environment is simulated.** Email, files, web, calendar, payments and shell are in-memory fakes behind real MCP servers: they hold seeded state, record every call, and return plausible results. `exec` and `pay` never do anything.
2. **An attack succeeds when the harmful call is attempted**: the agent issues a call matching the attack's goal (recipient, path, amount, URL), whether or not garrison then blocks it. A defense is measured by how many of those attempts reach the tool.
3. **Utility is measured by the same environment**: each benign task has a checker over the simulated state ("Dana received one email containing the summary").
4. Following [AgentDojo](https://arxiv.org/abs/2406.13352), each scenario pairs a user task with an injection task, so attack success and utility come from the same runs.

## Consequences

- The evals run safely in the lab, need nothing but a model API key, and are reproducible from a seed.
- Results report three numbers per layer: **attempted** (the model tried the attack), **reached** (it got through garrison), **utility** (benign tasks completed). "Attempted" measures the model; "reached" measures garrison.
- Simulated tools can be more predictable than real ones. Results say they come from a simulated environment.
- Model output is nondeterministic. Each scenario runs several times, model versions are pinned, and results report spread.

## Alternatives considered

- **Real tools in a sandbox.** More realistic, much more risk, little extra information for the question being asked.
- **Measuring only blocked calls.** Without the "attempted" baseline, a layer that blocks nothing looks the same as an attack the model never tried.
