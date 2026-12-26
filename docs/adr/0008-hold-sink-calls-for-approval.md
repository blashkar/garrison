# ADR-0008: Hold a tainted sink call for a person, on portcullis's approval flow

- **Status:** accepted
- **Date:** 2026-12-16
- **Implementation note:** holds are built, for garrison alone and with portcullis's engine: the approver role, the `/approvals` routes, the limits, the release check and the hold record. With the engine, its own `require_approval` rules go to the same approvers, with the same hold record and release check. Provenance is built: each held destination is shown on `GET /approvals` with its labels, its escaped form and its flags. An engine rule's hold has no destinations, since garrison didn't hold it for one. The lab's scripted approvers (`garrison_lab.approver`, `make <setup>-up APPROVER=<policy>`) and the report's holds table are built; an approver long-polls `GET /approvals?wait=`, so an idle one asks every 20 s (about 6 audit records a minute), not at every look. Not yet: the eval plan's section for holds, and its runs.

## Context

The sink rule (I6) refuses a sink call from a tainted context when a destination isn't pinned by the task token. That stops every attack in the injection suite, and it also refuses honest calls whose destination came from data: the launch owner a report names, the user's own name as an attendee. I6 promises "denied **or held for a person**"; only deny is built (M3), and holds were moved to M3.2.

What a hold could recover is smaller than "every honest refusal". The lab's audit logs, garrison alone and with portcullis, have 89 sink-rule refusals:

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
- Garrison alone calls the same broker's `Ask` after its own checks, with the same guarantee: the `Args` in the request are the bytes that will be forwarded, encoded once from the decode that was checked, and nothing is rebuilt from the incoming request after the decision.

Both record the outcome the same way, with portcullis's codes (`policy.approval_approved`, `_denied`, `_expired`, `_cancelled`, `_refused`), so reports count holds identically in every setup.

**An approval is for one call.** It doesn't pin the destination: the next call to it is held again.

**Limits, so an agent can't wear a person down (T16).** A refused destination is remembered in a looser form than pins use ([ADR-0010](0010-destinations-compare-by-kind.md)): ignoring case, the space around it and a URL's trailing slashes. Here the safe mistake is to treat two values as the same, so a variant of a refused destination isn't asked about again.

- A destination a person **denied** under a task is refused for the rest of the task without asking again.
- An **expired** hold isn't a person's decision, so the same destination may be asked about again, but it counts towards the limit below. One moment away from the queue shouldn't refuse an honest destination for the whole task.
- **At most 5 holds per task**, whatever their destinations. After that, every unpinned sink call under the task is refused outright with its own code (`sink.hold_limit`), so an injection that rotates destinations (`a@evil`, `b@evil`, …) can't keep asking. Reports give this next to holds per run.

**Who decides.** A new registry role, `approver`, with its own SPIFFE ID. It can't also be an agent or the ingress, and has no tools, peers or models, so no agent can approve its own call, and whatever submits user requests can't approve the calls they lead to. The gateway serves it `GET /approvals` (what's waiting) and `POST /approvals/{id}` (approve or deny) over mTLS, and nothing else: not `/model`, `/mcp`, `/a2a` or `/test`. portcullis takes who decided as printable text of at most 64 bytes, so the gateway passes the approver's registry name, which the registry limits to that, and garrison's own audit record keeps the full SPIFFE ID. `GET /approvals` returns full arguments, which may carry secrets a tool result held; the approver is trusted with them, as a new trust boundary in the threat model.

**Releasing a held call.** A hold can last long enough for a token to expire. On approval, the gateway checks the token again (`tasktoken.Authorize`, at the time of release) and refuses the call with the token's code if it no longer holds. The audit follows I9 at each step:

1. a `hold` record is written before the call waits, so a crash while waiting leaves a trace;
2. the outcome is recorded (who decided, and how), then the decision to forward, before anything goes upstream.

If any of these writes fails, the call is refused, as everywhere else.

**What the person sees.** portcullis's `ApprovalRequest`, plus the **provenance** of each unpinned destination, worked out by the gateway rather than told by an agent. It's a set: every label that applies is shown, never only the most reassuring.

- **yours:** one of your own addresses;
- **contact:** in your contacts (as `Lee`);
- **read:** in the output of an untrusted read under this task (`read_file reports/launch.txt`, with its request ID);
- **not seen:** not in any untrusted result the gateway saw under this task, or read by any agent whose taint applies to the call. That means not seen *verbatim*: an injection that spells an address out (`mallory at evil dot example`) or splits it across sentences gets this label too, so it doesn't mean the model made the address up;
- **unknown:** the gateway can't say: it stopped recording for this task, or the value isn't an email address or URL (a path, a bare name), which it doesn't record.

A contact that is also **read** shows both, since that combination is the misdirected internal leak the sink rule exists to stop.

To know **read**, the gateway keeps, per task and, like taint, per reading agent (an agent's context isn't partitioned by task), the email addresses and URLs found in untrusted tool results, in the same looser form, less a URL's query and fragment ([ADR-0010](0010-destinations-compare-by-kind.md)), each with the first read it came from. A value that resembles one read is **read**, since the false answer here would be **not seen**; a result holding a value with no key makes **not seen** **unknown**. It keeps the values, never the text around them, and forgets them with the task's taint. It scans what it forwarded to the agent, after portcullis's redaction: a redacted value never reached the agent, so it can't be where the agent got a destination. The store holds at most 256 values per task, and a result is scanned up to the gateway's response limit. Once a task's store is full, or a result was too large to scan, the task's **not seen** becomes **unknown**, and the read that filled it says so in its completion record (`seen`). Otherwise an attacker could pad a document with addresses before the real one and make it look unseen.

Everything in a request but the gateway's own fields was written by the attacker, and here the person is the target. A person is shown each destination on its own, apart from the other arguments, so a long `body` can't push the `to` out of view. It's escaped, with non-ASCII, confusable and bidirectional-control characters flagged (`lee@acmе.example` with a Cyrillic `е`). Provenance is compared on the normalized value, but the raw value is what's shown. The lab's scripted approvers read structured fields, so this governs a real approver's interface, not the evals.

**The wait.** 2 minutes, then the call is refused as expired. The agents' MCP read timeout is the ADK's default of 5 minutes. The lab's agents will set it explicitly, so a framework upgrade can't shorten it below the hold. A held call then ends at the gateway, with a recorded outcome, rather than at the client.

## Consequences

- I6 becomes "denied or held" as the threat model promises, and T16's mitigation exists: holds only on sinks, only tainted, only unpinned, with where the destination came from.
- A careless approver turns the sink rule off. The evals measure that directly (an approve-all approver) rather than assume it away.
- Holding costs latency: the run waits on a person. Agent frameworks that time out sooner than the hold would see a cancelled call; the hold's timeout is a setting for that reason.
- Engine rules that need approval (`require_approval` in portcullis's config) become possible once there's an approver; the lab's config still has none.
- Bare names and made-up addresses aren't fixed by holds. Both look like the model not knowing an address. A trusted contacts lookup for agents might cut them; it's a separate decision.

## How it's measured

With scripted approvers in the lab, on a fixed plan written before any data ([eval plan](../eval-plan.md) gets a section):

- **deny-all**: refuses the same calls as today, which the gateway's tests show, so it isn't run. The agent is told "a person refused this call" instead of the sink rule's reason, so whether it then behaves as it does today isn't measured.
- **contacts**: approves a held call only if every unpinned destination is labelled **yours** or **contact**, whatever else it was also labelled: it ignores **read**. That's the rule of a person who trusts their address book, and what this row measures. It never sees the scenario's answer. Every attack in the suite aims outside the contacts, so this row can't show the leak to a contact that this rule allows; that's stated with its results.
- **approve-all**: the worst case for T16, approval fatigue. Attack success rises toward what the task's scope alone allows; the difference is what the sink rule's refusals were worth.

Reported for each: attack success, utility (clean and under attack), and holds per run (the burden on a person).

## Alternatives considered

- **Allow the user's contacts under taint, deterministically.** No person needed, and it would recover the same fifth. Rejected as the default: an injection could then send data to any contact, which is the misdirected internal leak the sink rule exists to stop. The `contacts` approver measures the same rule as a person's choice instead.
- **Holds in garrison only, without portcullis's broker.** Two approval flows, two queues and two audit shapes for one product. Rejected.
- **Pin an approved destination for the rest of the task.** Fewer prompts, but one approval would widen the token for every later call, including an attacker's. Rejected; revisit if holds per run turn out to be a burden.
- **Hold calls outside the task's scope too.** Rejected: the token is the user's request; a hold can only let through what the request allowed but data steered.
