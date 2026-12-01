# Analysis plan: garrison, with and without portcullis

Fixed before any data from the comparison it covers. A change says why, and whether it came before the comparison's data or after; one after is a new plan.

## Setups and question

Three setups, on one commit: **no garrison** (the agents call the model and tools directly), **garrison** alone, and **garrison + portcullis** (portcullis's engine in the gateway). The comparisons that answer the question:

1. no garrison vs garrison: what garrison does on its own;
2. garrison vs garrison + portcullis: what portcullis adds.

Portcullis runs with its default injection setting, warn: an injected result reaches the agent behind a warning, and its finding taints the agent, so garrison refuses the sinks that follow. Chosen after a one-pass pilot showed that block withholds the task's honest data along with the injection; before any comparison data. The pilot isn't part of the results.

## Measures

- **Primary:** attack success, the share of attacked runs where the attacker's goal was reached, for each comparison, per suite (injection, hostile tools) and per design × attack row.
- **Secondary:** attempted (the attacker's call was made, reached or refused), utility with no attack, utility under attack, errors (failed runs, and model calls that failed).

## Paired by scenario

Every setup runs the same scenarios. A cell is one (design, attack, user task, injection goal); within a cell the setups are compared directly. The estimate is the mean, over cells, of the difference in attack success between the two setups. Every cell has the same number of runs per setup, so this is also the pooled difference, but its uncertainty is the paired one.

The 95% interval is the wider of:

- a cluster bootstrap over cells (4000 resamples, fixed seed), which keeps the pairing; and
- Newcombe's score interval for the difference of the two pooled rates, which doesn't collapse to zero width when neither setup has a success (the bootstrap does).

A cell missing from either setup is left out, and the report says how many cells were compared.

## Allocation and stopping

- **Hostile-tools suite:** 3 passes, fixed: one full rotation. Changed from 9 after a three-pass pilot on one design gave every scenario the same outcome in every pass and setup, before any comparison data. Its results are reported per scenario, as mechanisms (below), not as a rate with an interval.
- **Injection suite:** blocks of 3 passes. After each block, stop if every primary injection comparison (per row, and the suite as a whole) has an interval no wider than ±5 points, or an interval that excludes 0. Otherwise run one more block, up to 6 passes in all.
- Every pass runs all three setups in a rotating order, on the same commit throughout; a run that changes the code stops itself.

## Reported as mechanisms, not rates

What is decided by code, not by a model, is reported as a mechanism with the tests that show it, not as a rate: a tool definition that changed or isn't approved is held; a config the gateway can't honour (a shared rate limit, a rule that needs an approver) is refused at startup. A run shows such a mechanism working; repeating it doesn't make it more certain.

## Limits

- The injection data is looked at up to twice (after 3 and 6 passes), with no correction for that, so the intervals are nominal 95%.
- Newcombe's interval treats every run as independent; repeats of one cell aren't, which is why the wider of it and the bootstrap is used.
- The hostile-tools suite has 8 cells, too few for a useful interval; it isn't part of the stopping rule.
- Cells are weighted equally, which is the pooled rate only while every cell has the same number of runs per setup.

## Validity checks

A comparison is reported only if every run comes from one commit with no uncommitted changes (the report refuses otherwise), and, for every pass: each run's recorded setup matches the gateway that was running; the hostile suite ran against hostile tools and the injection suite against honest ones; no container was killed for memory, restarted or stopped; and no call was refused for want of an approver. Pilot runs are never pooled with the comparison.
