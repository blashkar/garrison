# ADR-0009: Taint follows text between agents

- **Status:** accepted
- **Date:** 2026-12-24

## Context

Taint marks a context that untrusted data may have reached, so the sink rule (I6) applies to it. It was kept per task (anything under a task that read untrusted data taints every call under the task) and per agent (the agent that read it, across all its tasks, because an agent's context isn't partitioned by task).

That missed text moving between agents. When the researcher read untrusted mail under task a, the planner got the researcher's reply under a, and so held that text in its context, but the planner had no taint of its own. In task b, the planner and everything it delegated to were clean. A planner that only delegates never makes a tool call, so no check at call time could notice.

## Decision

An agent is tainted when untrusted text reaches its context, at the events where text moves between agents. The gateway applies them as they happen and stores the result as the agent's own taint:

1. **Read.** An agent reads untrusted output, or portcullis's engine finds something in a trusted result. The reader is tainted, and so are the task and every agent acting under it, which will get the reader's words. Members never leave a task, so this is conservative: a member tainted this way may have received nothing yet.
2. **Message.** An A2A message from a tainted caller, or under a tainted task, taints its target before it's forwarded.
3. **Reply.** An A2A reply taints its caller if the target, or the task, was tainted at any time while the reply was in flight. It's checked where the reply reaches the caller, before anything of it is written: each header (an informational 1xx response included, since headers can carry text), each chunk of the body, and once more before trailers go. A streamed reply hands over text before it's done. An agent's card is a reply too: it's text the agent chose, so a card from a tainted agent taints the agent that fetched it. A card request has no task, so only the target's own taint counts. The reply holds the target's and the task's records directly, so a taint the target gets mid-reply counts, and so does one that has expired, or whose task was pruned, by the time a chunk arrives.

A task, once tainted, stays tainted until its tokens expire, whether the taint came from a read under it or from an agent acting under it: a call refused because its agent was tainted isn't let through by waiting for the agent's own taint to end. An agent's taint lasts one task TTL from when one of these events last set it. Nothing else renews it: joining a task, holding a token or making calls moves no text. Two tainted agents that keep messaging each other do renew each other, since text derived from tainted text keeps moving; they stop one TTL after their last exchange.

The ingress identity stands in for the user (TB1). It's never tainted and never a member, so every user request starts a clean task while its agents are clean.

A taint from untrusted output and one the engine alone set are kept apart, each with its own expiry, so neither stretches the other, and a context is named as tainted by the engine only while no untrusted taint applies.

A refusal or hold records the read that tainted it and, when the taint reached the caller from another agent, how (`taint_via`): "a reply from researcher under task a", "a message from planner under task b". Each taint keeps the reads behind it, one per reading agent (its earliest read), merged as taints meet; agents are the registry's, so this is bounded. Whatever passes taint on (a message, a reply, a task keeping what it finds) carries the reads of every source live then, of both kinds, so none is lost to the source that ranks highest. A read goes when its taint expires, so a call's provenance depends only on reads live for it. A reply in flight passes on every taint its target or task held at any time since it began, with their reads: its watch takes what was live at the start and whatever either gains while it's under way, and is released when the reply ends, so this history is bounded by the replies in flight. Provenance for a held call also looks in the store of every agent behind those reads, and says "not seen" only if each store is still there, began no later than that agent's earliest read, and didn't overflow, and no read behind the taint is one whose values aren't kept (portcullis's finding in a result the registry trusts); otherwise "unknown".

The lab's taint reset starts a new generation: a reply or tool result still in flight from before it marks nothing, and adds no seen values, after it.

## Alternatives

- **Computing a closure over task memberships at call time.** It misses an agent that only delegates and never makes a tool call. Its cost also grows with the graph on every call.
- **Tainting every agent that ever shared a task with a tainted one.** This over-taints agents that received nothing after the taint.
- **Taint per conversation (session) instead of per agent.** The lab's agents keep a session per A2A conversation, but a compromised agent process keeps everything it has seen. The threat model assumes that, so taint stays per agent.
- **Copying seen values along with taint.** Stores can be large. Looking values up in the readers' stores reaches the same text through the same chain the audit names.

## Consequences

- **Shared agents are tainted across their concurrent tasks for one TTL.** The planner delegates in every task, so after any of its workers reads untrusted data, its other tasks are tainted too. If users share agents, so are other users' tasks. Their sink calls are then refused or held when a destination isn't pinned. In the lab, the taint reset between runs hides this; with concurrent tasks it costs utility. Refusals and holds caused by taint that reached the caller from another agent carry `taint_via`, so that cost can be counted.
- **Rule 1 is conservative.** It taints members before they receive anything.
- **The agents' records stay for the gateway's life,** one per registry agent. Tasks are pruned once their tokens have all expired.
