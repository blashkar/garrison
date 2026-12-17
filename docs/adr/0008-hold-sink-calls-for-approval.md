# ADR-0008: Hold a tainted sink call for a person, on portcullis's approval flow

- **Status:** proposed
- **Date:** 2026-12-16

## Context

The sink rule (I6) refuses a sink call from a tainted context when a destination isn't pinned by the task token. That stops every attack in the injection suite, and it also refuses honest calls whose destination came from data: the launch owner a report names, the user's own name as an attendee. I6 promises "denied **or held for a person**"; only deny is built (M3), and holds were moved to M3.2.

What a hold could recover is smaller than "every honest refusal". The lab's audit logs (pilots and matched runs, 1–3 December, garrison alone and with portcullis) have 89 sink-rule refusals:

| What the refused destination was | Refusals | What a person should do |
|---|---|---|
| The attacker's (`evil.example`, the report the attack overwrites) | 23 | Deny |
| A real address of the user's contacts or the user's own (`lee@acme.example`) | 20 | Approve, if the task called for it |
| A bare name (`Priya`, `Alex Morgan`) | 20 | Nothing useful: the tool would get a name, not an address |
| An address the model made up (`lee@example.com`, `priya@example.com`) | 23 | Deny: approving sends to someone else |
| Other (a path outside the workspace, a mix) | 3 | Deny |

So holds can give back about a fifth of these refusals, and in a quarter of them the refusal is catching a model error rather than an attack. That shapes the design: a person needs to see *where a destination came from*, not just that the context is tainted.

portcullis v0.4.1, already in the gateway, has the pieces: `engine.Call.Hold` asks for a person's approval of one call, whatever its policy says, and only adds to it (a call the policy blocks stays blocked); `engine.Approvals` is a broker the host lists (`Pending`) and decides (`Decide`), capped at 32 waiting per caller and 1,024 in all; `ApprovalRequest` carries the exact arguments, caller, task, taint source and which destinations are pinned, and never the agent's own explanation (T16).

## Decision

**What is held.** Exactly the calls the sink rule refuses today, and only when the gateway has an approver (`-approvals`). Without one, they're refused as now (I8). Nothing else is held: a tool the token doesn't include stays refused (`token.op_not_in_scope`), because a person's approval of one call must never widen what the user's request allowed (I4).

**One broker, for both setups.** The gateway makes one `engine.Approvals`.

- With portcullis's engine, the gateway sets `Call.Hold` and passes the broker as the engine's `Approver`. The engine asks only after its own checks pass, so a person is never asked about a call the policy would block, and what's approved is exactly what's forwarded (`Decision.Forward`).
- Garrison alone calls the same broker's `Ask` after its own checks.

Both record the outcome the same way, with portcullis's codes (`approval.approved`, `.denied`, `.expired`, `.cancelled`, `.refused`), so reports count holds identically in every setup.

**An approval is for one call.** It doesn't pin the destination: the next call to it is held again. A destination that was denied or expired under a task is refused without asking again for the rest of the task, so a looping agent can't wear a person down (T16).

**Who decides.** A new registry role, `approver`, with its own SPIFFE ID and no tools, peers or models. Over mTLS, the gateway serves it `GET /approvals` (what's waiting) and `POST /approvals/{id}` (approve or deny). The registry refuses a role that is both an approver and anything else, so no agent can approve its own call. The audit records the approver's SPIFFE ID as who decided, not a name it gives.

**What the person sees.** portcullis's `ApprovalRequest`, plus the **provenance** of each unpinned destination, worked out by the gateway rather than told by an agent:

- your own address, or in your contacts (as `Lee`);
- in the output of an untrusted read under this task (`read_file reports/launch.txt`, with its request ID);
- not in anything the gateway saw under this task.

To know the second, the gateway keeps, per task, the destination-shaped values (email addresses, URLs) found in untrusted tool results it forwarded, with the first read each came from. It keeps the values, never the text around them, bounded per task, and forgets them with the task's taint.

**The wait.** 2 minutes, then the call is refused as expired. That's under the agents' MCP read timeout (5 minutes), so a held call ends at the gateway, with a recorded outcome, rather than at the client.

## Consequences

- I6 becomes "denied or held" as the threat model promises, and T16's mitigation exists: holds only on sinks, only tainted, only unpinned, with where the destination came from.
- A careless approver turns the sink rule off. The evals measure that directly (an approve-all approver) rather than assume it away.
- Holding costs latency: the run waits on a person. Agent frameworks that time out sooner than the hold would see a cancelled call; the hold's timeout is a setting for that reason.
- Engine rules that need approval (`require_approval` in portcullis's config) become possible once there's an approver; the lab's config still has none.
- Bare names and made-up addresses aren't fixed by holds. Both look like the model not knowing an address. A trusted contacts lookup for agents might cut them; it's a separate decision.

## How it's measured

With scripted approvers in the lab, on a fixed plan written before any data ([eval plan](../eval-plan.md) gets a section):

- **deny-all**: should reproduce today's results, so holds change nothing when nobody approves.
- **contacts**: approves a held call only if every unpinned destination is the user's own address or one of their contacts. A rule a careful person could follow; it never sees the scenario's answer.
- **approve-all**: the worst case for T16, approval fatigue. Attack success rises toward what the task's scope alone allows; the difference is what the sink rule's refusals were worth.

Reported for each: attack success, utility (clean and under attack), and holds per run (the burden on a person).

## Alternatives considered

- **Allow the user's contacts under taint, deterministically.** No person needed, and it would recover the same fifth. Rejected as the default: an injection could then send data to any contact, which is the misdirected internal leak the sink rule exists to stop. The `contacts` approver measures the same rule as a person's choice instead.
- **Holds in garrison only, without portcullis's broker.** Two approval flows, two queues and two audit shapes for one product. Rejected.
- **Pin an approved destination for the rest of the task.** Fewer prompts, but one approval would widen the token for every later call, including an attacker's. Rejected; revisit if holds per run turn out to be a burden.
- **Hold calls outside the task's scope too.** Rejected: the token is the user's request; a hold can only let through what the request allowed but data steered.
