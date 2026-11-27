# garrison

**Zero-trust identity and governance for multi-agent systems.**

[portcullis](https://github.com/blashkar/portcullis) guards the gate between an agent and its tools. garrison governs everyone inside the walls: every agent gets a verifiable identity, every task carries a scoped grant that only narrows as work is delegated, and every agent-to-agent, agent-to-model and agent-to-tool call goes through a gateway that checks it.

> **Status:** just started. So far: the isolated lab the project is developed and attacked in. The threat model and architecture come next.

## The lab

garrison's agents are deliberately attacked, so they never run on the developer's machine directly. They run in a Lima VM defined in [`lab/agentlab.yaml`](lab/agentlab.yaml):

- **Files:** only this repo, read-only (a writable `.git/` would let code in the VM plant hooks that git on the Mac runs), and `.lab-out/` for results. Not the home folder, which Lima shares by default.
- **Credentials:** no SSH agent forwarding, no keys.
- **The Mac:** the VM can't open connections to it, except DNS to Lima's own resolver.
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
ok    control: a dashboard port (8085) is forwarded to the Mac
ok    any other port (20663) is not forwarded
ok    Docker runs rootless
ok    Docker can't see the Mac's home folder either
ok    DNS works (Lima's resolver on the Mac is the one allowed exception)
ok    the VM can reach the internet over HTTPS (needed for model APIs)
```

**What it doesn't cover:** the VM user has passwordless `sudo`, so root in the VM can remove the host block; the VM boundary itself is what's left. Docker is installed with `get.docker.com`, as in Lima's template, not pinned.

## License

MIT
