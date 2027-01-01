# 05 — Scheduling and recovery

[Design index](README.md) / Code Security v1.20

Temporal runs the work. MongoDB records which reviews the application accepted, their order, the evidence collected and the published results. A reader can open a completed review without contacting Temporal. A worker can restart without asking a model to repeat a response already recorded in Workflow history.

## Scheduling by local time

The MVP defines projects and their calendar rules in Python. The full v1 API exposes the same values:

```json
{
  "dailyAt": "03:00",
  "timeZone": "America/Toronto",
  "fullDay": "Sun",
  "paused": false
}
```

Use a [Temporal Schedule](https://docs.temporal.io/schedule) to start a short dispatch Workflow once a minute for the fixed project list. Register it under a stable ID at worker startup. Update it only when its definition changes. Skip overlapping dispatches. Each pass checks the durable deadlines, so a missed tick does not lose a review. The dispatch Workflow never waits for inference.

### Calendar rules

Store each project's next UTC instant as `nextRunAt` in MongoDB. Compute it in an Activity with [zoneinfo](https://docs.python.org/3.15/library/zoneinfo.html). Validate the IANA zone, local time and weekday. Try both `fold` values and round-trip each candidate through UTC. Skip an entirely missing date.

| Situation | Required behaviour |
| :---- | :---- |
| **Create or reschedule** | Choose the next future local occurrence. A schedule edit never replays past deadlines. |
| **Pause or resume** | Pausing clears `nextRunAt`. Resume at the next future slot. Skip only superseded scheduled work. Active and manual runs retain their place. |
| **Spring clock change** | Choose the first valid minute after the gap on that date. In Toronto on 14 March 2027, 02:30 becomes 03:00 local, or 07:00 UTC. |
| **Fall clock change** | Choose the earlier UTC instant. In Toronto on 7 November 2027, 01:30 runs once at 05:30 UTC. |
| **Worker downtime** | Combine missed slots into one run for the most recent due date. If any missed slot required a full scan, the combined run is full. |

## From a deadline to a scan

The dispatcher supplies the repository and pinned scan configuration to the scan Workflow. The Workflow returns a [reference to the MongoDB scan document](04-data-model.md#scan-document-and-workflow-result). That document tracks state and links to the outputs. The result of the Workflow contains no report data.

1. **Check the project.** Ignore paused, obsolete or future deadlines. If a scheduled review is still outstanding, leave the deadline in place. Other projects continue.
2. **Select the scope.** Enumerate due slots from the saved deadline through the current time. Sunday in this example replaces the daily check with a full scan. Choose full if any slot requires it or either full-scan flag is set.
3. **Accept once.** In one [MongoDB transaction](04-data-model.md#transaction-boundaries), check the schedule revision, deadline and outstanding run ID. Allocate the project sequence, insert the queued run, record the covered dates and advance `nextRunAt`. A repeated delivery reloads the saved decision.
4. **Start the head of each queue.** An Activity uses the Temporal client to start the first unfinished review under Workflow ID `review:<runId>`. Reject duplicate starts and treat an already running execution as success. The start happens outside the transaction. Each pass also checks unfinished runs even when no new deadline is due. This closes the gap if the worker stops after commit but before starting the Workflow.

### Worked example

The Toronto worker stops after Friday's review and restarts at 09:00 on Monday, 4 January 2027. Saturday, Sunday and Monday are due. The worker accepts one full review dated Monday because Sunday required one. It saves Tuesday 08:00 UTC as the next deadline. A duplicate dispatch cannot allocate a second run for Monday.

### Pausing and editing

On schedule or scope change, pause or resume, replace the schedule revision and deadline atomically. Mark superseded queued scheduled runs `skipped` and clear only their matching outstanding IDs. Preserve active and manual runs. A name or verification edit leaves deadlines intact.

Set `nextScheduledFull` on creation, resume or scope change. Consume it only when the first matching scheduled review starts. Recheck scope at first claim and upgrade to full if needed. Set `fullDue` after a failed full scan or one with coverage gaps for the current scope. Clear it only on a comparable success with full coverage. A manual success leaves `nextScheduledFull` intact.

## When does recovery need GitHub?

Submission and an unfinished V5 reader verify public visibility and numeric repository identity before acquiring the pinned source anonymously. After the reader seals its evidence, assessment through publication and their retries verify the saved excerpts, receipts and inventories locally. A GitHub outage or later visibility change does not block those stages.

An optional repair check needs GitHub only for a new commit comparison. Before reserving provider capacity, V5 verifies the public repository and records successful comparisons by run, numeric repository ID and ordered commit pair. Recovery checks finding eligibility and fresh evidence again, reusing a matching positive result locally. A failed or inconclusive comparison, or a crash before saving a positive result, can require another GitHub request.

## Which run is allowed to write?

Apply strict first-in, first-out (FIFO) order to scans and reassessments within a project. The future manual API commits a queued run and replay response together. It can request dispatch immediately after commit. Only missed scheduled dates combine.

- Claim the lowest unfinished sequence in a transaction. Verify the run is still eligible, pin commits and prior findings, and save the review budget. A retry uses the same inputs and position. A second project may proceed during backoff.
- Check the active run, execution generation and plan revision on every result write. A replacement worker replaying the same Workflow keeps the generation. Invalidate it before replacing a closed execution. Reject late writes and deduplicate unit results, observations and events by [stable keys](04-data-model.md#keys-that-protect-writes).
- Publish the final report and terminal run state together. Clear only the matching outstanding ID. A repeat after commit returns the recorded outcome. Verify source lineage before advancing current evidence. An older commit cannot silently replace newer evidence.

If a Workflow closed without recording a terminal outcome, inspect its status and the committed units. Record cancellation or exhaustion once. Recover other interrupted work only within its remaining budget, under a new generation and explicit recovery ID. Do not restart a healthy workflow because an Activity is slow. A terminal MongoDB run rejects new work even after Temporal history expires.

The [local scan queue](09-web-interface-and-api.md#local-scan-queue) records a cancellation request and revokes the matching manual slot in one transaction. A queued scan closes immediately. For a running scan the worker requests cancellation of the matching Temporal execution and checks again after a restart or lost reply. Keep the project occupied until cleanup or confirmed workflow closure. Check for cancellation before every model dispatch, including HTTP retries, and in the transaction that publishes the report.

## Retry policy and observable outcomes

Keep orchestration deterministic. Use [durable agent execution](06-agent-led-security-review.md#durable-agent-execution) for model and tool calls. Activities perform I/O. Temporal replays recorded results, but an Activity that did work before losing its acknowledgment may execute again.

| Situation | Worker behaviour |
| :---- | :---- |
| **Transient failure** | Set per-Activity timeouts and at most four attempts including the first. Back off from 30 seconds, cap at 10 minutes and honour longer provider delays within the run deadline. Disable overlapping provider retry loops. Fail invalid input immediately. |
| **Long operation** | Heartbeat during lengthy reads. Set a heartbeat timeout where progress is observable. Bound a model call with a request timeout and an Activity timeout. Cancellation stops new calls and preserves validated units and gaps. |
| **Capacity wait** | Wait in the Workflow without occupying an Activity slot. Rotate among ready projects for each provider. Reserve [budget](11-decisions-and-delivery-plan.md#g12-scheduling-on-a-single-host) for each actual call, including retries. A lost response may still cost money. |
| **Database unavailable** | Do not advance a deadline or report completion without a commit. Retry within limits and reconcile the unfinished run when storage returns. |

The hosted runner does not resend an uncertain model request, even when Temporal redelivers the Activity. On redelivery it recovers the previous timeout category from Temporal when available, so the checkpoint guard does not hide an earlier heartbeat or execution timeout. Terminal timeout handling also preserves the category. Only fixed diagnostic categories leave the Activity; provider bodies, exception text and agent transcripts do not.

Development inference permits one retry loop for HTTP 5xx from any provider and HTTP 429 explicitly reporting Kimi throttling or overload. These responses share three total HTTP attempts, with 2- and 4-second waits inside the original deadlines. Respect a longer Kimi `Retry-After` on a retryable 429 or stop if the wait cannot fit. Insufficient quota and ambiguous 429s stop immediately. Keep SDK retries disabled.

The runner never retries uncertain transport failures, timeouts, broken streams, cancellation, capped budgets or optional fix rechecks. It counts dispatches separately from returned usage and retains only bounded status/timing metadata and sanitized correlation IDs. A server error can still follow upstream work, so a retry can duplicate work and charges. See the [hosted runner guide](guide.md#run-an-approved-hosted-review).

### Provider capacity and worker loss

The hosted worker checks the current `maxConcurrentRequests` before reserving a model attempt. MongoDB stores a queue per trusted provider in `provider_capacity`, independent of model IDs and catalog revisions. A full queue returns control to Temporal for five seconds. A waiting run keeps its place and exposes `waitingForProvider` on run detail. Each new call joins behind existing waiters. Calls keep their slot through streaming and any bounded HTTP retries. A worker releases only its own slot.

After a crash, abandoned waiters expire after two minutes. An in-flight reservation expires after 16 minutes, beyond the 15-minute model deadline and the worker’s 15½-minute safety timeout. Reclaiming capacity never authorizes replay of an uncertain attempt. A provider can continue processing after the client disconnects.

### Translate execution into the API

| Outcome | Public behaviour |
| :---- | :---- |
| `queued` or `running` | Keep one run ID. Unknown counts are null. Once started, stay `running` during retries and include retry timing in `message`. |
| `complete` | The review finished its required stages and published a usable, validated report. Zero observations is valid. Show [coverage gaps](06-agent-led-security-review.md#how-the-backend-determines-completion) separately. Only a comparable success with full coverage advances `lastCompleteScan`. |
| `failed` | The scan started but stopped before publication, failed validation or produced no usable assessment. Preserve saved work and the reason. |
| `skipped` | The scan never started, for example because a newer request superseded it. Keep the baseline. |

## Recovery tests

**G1 verification pending.** Use [local services](guide.md#local-development), two workers and scripted inference. A failed case blocks release.

1. Roll back acceptance. Require no run or deadline change. Then stop immediately after commit and before Workflow start. Race two dispatches and require one review under the original ID.
2. Replace a worker after a recorded model response and during a tool retry. Require no repeat of the completed request. Interrupt an unacknowledged call separately and verify retry limits and budget accounting.
3. Stop after MongoDB commits publication but before the Activity returns. Retry it. Require one immutable report, unchanged counts and citations, no duplicate events and the correct next deadline. Reject a late write from an obsolete generation.
4. Test both Toronto clock changes, missed Sunday, pause and scope changes. Delay the first of three runs and verify [project ordering](11-decisions-and-delivery-plan.md#g1-and-g2--one-recovery-and-ordering-test) while another project makes progress.
5. Restart each service independently. Check cancellation, exhaustion, restore and a long healthy review. With Temporal offline, read completed reports from MongoDB alone.

[Previous 04](04-data-model.md) / [Design index](README.md) / [Next 06](06-agent-led-security-review.md)
