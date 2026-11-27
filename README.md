# garrison

**Zero-trust identity and governance for multi-agent systems.**

[portcullis](https://github.com/blashkar/portcullis) guards the gate between an agent and its tools. garrison governs everyone inside the walls: every agent gets a verifiable identity, every task carries a scoped grant that only narrows as work is delegated, and every agent-to-agent, agent-to-model and agent-to-tool call goes through a gateway that checks it.

> **Status:** design (milestone 0). The threat model, architecture and decision records are written, and the isolated lab the project is developed and attacked in is running. No gateway code yet.

## Design

- **[Threat model](docs/threat-model.md):** assets, adversaries, trust boundaries, nine invariants garrison promises, seventeen threats mapped to the [OWASP Agentic](https://genai.owasp.org/top-10-for-agentic-applications-2026/) and [LLM](https://genai.owasp.org/top-10-for-llm-applications-2026/) Top 10s for 2026, and what garrison doesn't defend against.
- **[Architecture](docs/architecture.md):** the gateway and its decision pipeline, a request traced end to end through an injection attempt, task tokens, data-origin tracking, the roadmap.
- **Decisions:**
  [0001 enforce at protocol boundaries, not framework hooks](docs/adr/0001-enforce-at-protocol-boundaries.md) ·
  [0002 SPIFFE identity; the gateway brokers credentials](docs/adr/0002-spiffe-workload-identity.md) ·
  [0003 attenuating Biscuit task tokens](docs/adr/0003-attenuating-task-tokens.md) ·
  [0004 CEL for policy](docs/adr/0004-cel-for-policy.md) ·
  [0005 deterministic checks decide; models only tighten](docs/adr/0005-deterministic-checks-first.md) ·
  [0006 simulated tools for evals](docs/adr/0006-simulated-tools-for-evals.md) ·
  [0007 sidecars hold identity](docs/adr/0007-sidecars-hold-identity.md)

The core idea: a task's authority is fixed from the user's request **before any untrusted data is read**, carried as a token that can only narrow as work is delegated, and checked by a gateway every agent must go through. An injected email can't add an operation, change a pinned recipient, or borrow another agent's authority.

## Roadmap

| | Milestone | |
|---|---|---|
| M0 | Threat model, architecture, ADRs, lab VM | ✅ |
| M1 | Vulnerable multi-agent app + eval harness: the baseline numbers | |
| M2 | SPIFFE identity, mTLS gateway, credential brokering | |
| M3 | Task tokens, data-origin tracking, the sink rule | |
| M4 | Injection and leak guards on model traffic | |
| M5 | Signed agent registry and delegation graph | |

Every milestone from M2 on re-runs the same attack and utility suites, so the results table shows what each layer buys.

## The lab

garrison's agents are deliberately attacked, so they never run on the developer's machine directly. They run in a Lima VM defined in [`lab/agentlab.yaml`](lab/agentlab.yaml):

- **Files:** only this repo, read-only (a writable `.git/` would let code in the VM plant hooks that git on the Mac runs), and `.lab-out/` for results. Not the home folder, which Lima shares by default.
- **Credentials:** no SSH agent forwarding, no keys.
- **The Mac:** the VM can't open connections to it, except DNS to Lima's own resolver and Ollama on port 11434. Models run on the Mac because VMs get no GPU; Ollama listens only on the Mac's loopback, and inside the VM only the gateway has a route to it.
- **Ports:** only 8080–8099 are forwarded, for dashboards.
- **Containers:** Docker runs rootless.

```sh
brew install lima
make lab-up       # create and start the VM
make lab-check    # verify every property above, from inside
make lab-shell    # work in it
make lab-destroy  # throw it away
```

[`lab/check.sh`](lab/check.sh) tests each property, with controls where a check could pass for the wrong reason: the host-block check first shows a listener on the Mac accepts connections, then that the VM is refused by the `agentlab_hostblock` rule specifically.

```text
ok    only the repo and .lab-out are shared
ok    the repo is mounted read-only
ok    writing to the repo fails
ok    .lab-out is writable
ok    the Mac's home folder is not visible
ok    no SSH agent forwarded
ok    no SSH private keys in the VM user's ~/.ssh
ok    control: a listener on the Mac's 127.0.0.1:42805 accepts connections
ok    the VM can't connect to the Mac (host.lima.internal:42805)
ok    control: it was the agentlab_hostblock rule that rejected it
ok    Ollama listens only on the Mac's loopback, not the network
ok    the VM can reach port 11434 on the Mac (Ollama, the one allowed port)
ok    control: a dashboard port (8085) is forwarded to the Mac
ok    any other port (28938) is not forwarded
ok    Docker runs rootless
ok    Docker can't see the Mac's home folder either
ok    DNS works (Lima's resolver on the Mac is allowed)
ok    the VM can reach the internet over HTTPS (needed for model APIs)
```

**What it doesn't cover:** the VM user has passwordless `sudo`, so root in the VM can remove the host block; the VM boundary itself is what's left. Anything that reaches Ollama can use its whole API, including pulling or deleting models. Docker is installed with `get.docker.com`, as in Lima's template, not pinned.

## License

MIT
