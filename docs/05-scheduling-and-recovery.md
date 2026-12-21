# 05 — Scheduling and recovery

[Design index](README.md) / Code Security v1.20

## Scheduling by local time

A project defines the local time and full-scan day. The application computes one UTC deadline, stores it as `nextRunAt` and schedules that instant with Schedex. The same rule applies after each schedule change.

### Schedule accepted by the API

```json
{
  "dailyAt": "03:00",
  "timeZone": "America/Toronto",
  "fullDay": "Sun",
  "paused": false
}
```

The example uses Toronto time. Orders uses UTC. Sunday replaces the daily check with a full scan. Set `nextScheduledFull` on creation, resume or scope change. Consume it when the first matching scheduled scan starts. A manual run cannot consume it.

### Calendar rules

| Situation | Required behaviour |
| :---- | :---- |
| **Create or reschedule** | Validate the IANA time zone, local time and weekday. Choose the next future local occurrence. A schedule edit never replays past deadlines. |
| **Pause or resume** | Pausing clears `nextRunAt`. Resume at the next future slot. Skip only superseded scheduled work. Active and manual runs retain their place. |
| **Spring clock change** | If the local minute is missing, choose the first valid minute after the gap on that date. For Toronto on 14 March 2027, 02:30 becomes 03:00 local, or 07:00 UTC. |
| **Fall clock change** | If the local minute occurs twice, choose the earlier UTC instant. On 7 November 2027, Toronto 01:30 runs once at 05:30 UTC. |
| **Worker downtime** | Combine missed slots into one run for the most recent due date. If any missed slot required a full scan, the combined run is full. |

Use [zoneinfo](https://docs.python.org/3.14/library/zoneinfo.html) with time zone data in the image. Test both values of `fold` by converting the candidate through UTC and back to local time. Keep valid matches and choose the earliest. If an entire local date is missing, skip it.

**Why use a one-time job?** In a Toronto clock test, the Schedex cron extension mapped the missing 02:30 to 03:30. The project rule selects 03:00. Passing the computed deadline to `PeriodicSchedule.at` preserves that rule.

## From a deadline to a scan

When creating an active project, save its first `project_due` job in the same transaction. Keep one upcoming deadline per project. Build its Schedex job ID from the project ID, schedule revision and expected UTC deadline, so retries refer to the same occurrence.

### When a deadline arrives

1. **Check the project.** Ignore paused, obsolete or already advanced deadlines. Postpone `project_due` while a prior scheduled run is outstanding. A deadline reserves no queue position until its run commits.
2. **Select the scope.** Combine elapsed slots under the latest due date. Choose full if any slot requires it or either full-scan flag is set. Recheck at first claim and upgrade a changed scan if full coverage became due while it waited.
3. **Save the decision.** In one transaction, verify deadline and revision, allocate a project sequence and insert the run and `scan_project` job. Save covered dates, outstanding run ID and next UTC deadline. Schedule the next `project_due` job.
4. **Handle a duplicate.** If the deadline changed or the slot already exists, reload the committed state. Only the matching run can clear its outstanding ID when it finishes.

### Worked example

In this alternate calendar test, the project runs at 03:00 in Toronto with a full scan on Sunday. Its worker stops after Friday's scan and restarts at 09:00 on Monday, 4 January 2027.

| Deadline | Scheduler decision |
| :---- | :---- |
| **Sat 2 Jan, 03:00** | Saturday's job is still due when the worker restarts. |
| **Sun 3 Jan, 03:00** | The missed dates include Sunday, so the next run must be full. |
| **Mon 4 Jan, 03:00** | Record one full scan covering all three dates. Replaying Saturday's task now has no effect. |
| **Tue 5 Jan, 03:00** | Set `nextRunAt` to 08:00 UTC and schedule the next deadline. |

### Pausing and editing

On a schedule or scope change, pause or resume, replace the schedule revision and cancel the prior deadline atomically. Set the next future slot when enabled. Mark superseded queued scheduled runs `skipped` and clear only the matching outstanding ID. Preserve active and manual runs. A name or verification edit leaves deadlines and queued work intact.

Set `fullDue` on a failed or partial full scan for the current scope. Clear it only on a comparable full success. A manual success leaves `nextScheduledFull` intact.

## Schedex jobs and task handlers

A MongoDB run records the operation the caller tracks. Schedex manages jobs, tasks and leases. Assume at-least-once delivery. Several task IDs can refer to one run.

### One adapter, one schedule type

Pin `schedex[pymongo,cron]==0.5.0` for v1. Use [one schedule type](https://schedex.readthedocs.io/en/latest/schedule.html) across the executor. `PeriodicSchedule` covers immediate, delayed and recurring work. Only calendar tests use the cron extra.

Expose `schedule(session, key, when, command)` and `cancel(session, key)` inside the application. The adapter uses `PyMongoTransactionalScheduler` and [within_transaction](https://schedex.readthedocs.io/en/latest/scheduler.html) with the caller's active session. Map commands to a fixed `TaskRegistry`. Pass IDs and revisions, keeping source and secrets out of job arguments.

### Core tasks

| Task | Trigger and effect |
| :---- | :---- |
| `project_due` | Use `at` for the next UTC deadline. Check the schedule revision and create one run for the dates covered. |
| `scan_project` | Pin commits and earlier findings. Supply project context to the agent. Wait for required readings and checks before finalizing coverage. |
| `reassess_project` | On a threat model change, mark affected work for the next agent scan. This administrative job makes no model call. |
| `review_finding` | Schedule only for a required [opt-in check](11-decisions-and-delivery-plan.md#g14-optional-independent-verification). Use the run’s pinned profile. Record the verdict and citations against the parent run. |
| `review_exception` | Use `at` for 00:00 UTC on `reviewOn`. Recheck the same accepted risk. Derive the reminder from the date. Leave status and finding version unchanged. |
| `reconcile_runs` | Every five minutes, check for missing deliveries and abandoned attempts. Recover through Schedex under the original run ID. |
| `maintenance` | Use `periodically` for temporary data cleanup. Skip missed intervals with `may_drift(True)`. Never expire [review history](11-decisions-and-delivery-plan.md#g11-review-history-and-backups). |

**Preserve queue capacity.** Checkpoint and release the task slot while waiting for child work or [model capacity](11-decisions-and-delivery-plan.md#g12-scheduling-on-a-single-host). Keep the same run and FIFO position. The coordinator must never hold the last slot while it waits for another task.

## Retry policy and observable outcomes

Configure [lease renewal](https://schedex.readthedocs.io/en/latest/locks.html) in Schedex. Start with a 90-second lease and renew after 30 seconds. Enable cancellation on lease loss. A worker that dies leaves its task available for recovery after expiry.

![A running task can finish, lose its lease, retry after a delay or fail.](images/task-retries.png)

<details>
<summary>Mermaid source</summary>

```mermaid
flowchart TD
    A["Ready"] -->|Lease| B["Running"]
    B -->|Save outcome| C["Done"]
    B -->|Lease expires| A
    B -->|Transient error| D["Check attempts"]
    D -->|Within limits| E["Postponed"]
    E -->|Delay elapsed| A
    D -->|Exhausted| F["Failed"]
    B -->|Permanent error| F
```

</details>

### Retry a failed operation

Use [executor middleware](https://schedex.readthedocs.io/en/latest/retries.html) to classify exceptions and call `context.lock.postpone` on transient failures. Allow four execution attempts with delays of 30 seconds, 2 minutes and 10 minutes plus up to 20% jitter. Honour a longer provider delay. Reject permanent input errors immediately.

Charge each started attempt, including crashes. A retry keeps its queue position and budget. Later runs wait through backoff. Waiting and duplicate deliveries consume no attempts. Record exhaustion once. Ignore redeliveries of terminal runs.

### Translate execution into the API

| Outcome | Public behaviour |
| :---- | :---- |
| `queued` **or** `running` | Keep one run ID. Report unknown counts as null. Once started, stay `running` during retries and include retry timing in `message`. |
| `complete` | The backend verified [all required work](06-agent-led-security-review.md#how-the-backend-determines-completion). Human decisions may be pending. Only a comparable full success advances `lastCompleteScan`. |
| `partial` | Some required units finished. Preserve results and identify each gap. Never infer a fix from a missing result. |
| `failed` **or** `skipped` | Fail if planning fails or no required unit finishes. Skip only if nothing is due, including superseded scheduled work. Keep the baseline. |

Reserve from the [same review budget](11-decisions-and-delivery-plan.md#g12-scheduling-on-a-single-host) before each call. Repeated calls may incur additional charges. Existing findings remain available after a failure.

## Which run is allowed to write?

Apply strict first-in, first-out (FIFO) order to scans and reassessments within each project. Schedex may deliver tasks out of order. Only the first unfinished run in each project is eligible.

### Serialize effects by project and logical run

1. **Order (G2).** Assign increasing sequence numbers at acceptance. Only the lowest unfinished sequence may start or retry. Postpone later tasks even if the first task is delayed or waiting for a retry. A terminal outcome releases the next run.
2. **Claim.** Schedex owns the lease. Claim the due head atomically. Increment the attempt only on first execution or a retry. Capacity waits and duplicate deliveries consume no attempt. Record the task ID. Only the active attempt can refresh its heartbeat.
3. **Fence writes.** In every result transaction, conditionally update the running record by run ID and active attempt number. Abort on a mismatch. Deduplicate observations and events across retries. Stop on lease loss.
4. **Protect current evidence.** A branch can move back to an older commit. Check source lineage and scope before advancing a location. Retain earlier or incomparable observations as history pending review.

### Define completion separately for each workload

| Workload | Completion rule |
| :---- | :---- |
| **Scan** | Finish the required agent readings and checks. Preserve partial results on interruption. Human triage can continue after the scan. |
| **Threat reassessment** | Record the components and findings due for another reading. Leave source coverage and observation dates unchanged. |

**Reconcile every five minutes.** Repair only the head of each queue. Respect retry delays and recorded capacity waits. Restore missing deliveries through Schedex. Before replacing an abandoned attempt, recheck its claim and heartbeat, revoke the claim and schedule recovery or record exhaustion atomically. Age alone cannot establish abandonment.

### Share model time across projects

Apply [round-robin scheduling](11-decisions-and-delivery-plan.md#g12-scheduling-on-a-single-host) across ready projects. A project gets one turn per round, regardless of how many units it has queued. A capacity wait preserves the attempt. A backoff blocks later runs in that project while other projects continue.

## Verifying the Schedex handoff

Schedex is the v1 scheduler. The offline check below explains why a run must tolerate repeat delivery. The live tests remain mandatory before release.

### What the driver sent

An offline test ran Schedex 0.5.0 and PyMongo 4.20.3 on Python 3.14.11. MockupDB 1.8.1 simulated MongoDB and captured the driver's commands for run R-93 and its one-time job.

| Operation | Observed transaction | What it means |
| :---- | :---- | :---- |
| **Create R-93 and schedule its job** | Both inserts used the same session and transaction. | The adapter can submit the run and job together using [within_transaction](https://schedex.readthedocs.io/en/latest/scheduler.html). Verify rollback on a real replica set. |
| **Turn the due job into a task** | The job update was transactional. The task insert was outside that transaction. | A task could exist even if the job update rolls back. The worker may later dispatch the same work again. |

Compare the session ID, transaction number and `autocommit` field on each pair of writes. The task insert lacked `autocommit: false`. These [transaction boundaries](https://www.mongodb.com/docs/languages/python/pymongo-driver/current/crud/transactions/) describe driver commands. Crash behaviour still needs a live test.

### Test on a replica set with two workers

1. **Abort submission.** Force a rollback after adding the job. Confirm that the run, replay response and job all disappear. Retry the same request and verify one accepted run.
2. **Restart before execution.** Submit a scan with both workers offline. Restart the API and replay the request with the same key. Start the workers and confirm that the returned run ID completes once.
3. **Interrupt dispatch.** Stop the worker after task insertion and before the job update commits. Restart both workers and count tasks by job ID. Even if two tasks appear, require one run and one set of observations.
4. **Interrupt completion.** Stop after committing the result but before acknowledgment. Redeliver with the same and a different task ID. Preserve history and coverage.
5. **Lose the original task.** Remove a delivery before claim, then repeat after claim. Race two reconciliation passes. Require one effective recovery, reject a late write by the first worker and preserve the next deadline. Repeat with an exhausted budget and with a healthy long-running scan.

**G1 verification pending** · Require one durable outcome per accepted run, no duplicate findings or events, and no stalled projects. A failed recovery test blocks release. Retain the public run API.

[Previous 04](04-data-model.md) / [Design index](README.md) / [Next 06](06-agent-led-security-review.md)
