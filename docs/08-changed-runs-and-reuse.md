# 08 — Changed runs and reuse

[Design index](README.md) / Code Security v1.20

## Which code needs another reading?

**Planned changed runs.** Today every [manual review](03-architecture-and-standalone-review.md#trace-a-manual-command) uses full scope. The daily and weekly rules below describe the scheduling design, not options in the application. For recovery within an active V5 run, see [what survives a retry](#what-survives-a-retry).

Compare the pinned source and threat model with the last successful review. Apply the [same filters](11-decisions-and-delivery-plan.md#g15-file-selection-and-review-order) to every read. Broaden uncertain scope only within the selected files. Include reassessments and unfinished work.

### Select work for the daily run

| Situation | Review decision |
| :---- | :---- |
| **Primary source changes** | Review all selected files in the changed primary repository. Revisit affected consumers within the other repositories’ selected paths. |
| **Supporting source changes** | Revisit primary code that relies on the affected behaviour. If the service cannot bound that set, widen the review to all potentially affected primary repositories. |
| **A file disappears** | Check the current source for a moved definition and revisit its consumers. A missing file alone cannot resolve a finding. |
| **Threat model changes or is retired** | Revisit affected findings, pending observations and components even if commits are unchanged. Require a full review if the scope is unclear. |
| **Pending observation** | Revisit the affected code on the next scan. Reuse the queue identity. Mark evidence stale when a required source cannot be refreshed. |
| **No work due** | First verify that all selected repositories are still public. Skip only with comparable coverage, no changes, no pending work and no full scan due. |
| **Weekly or manual full scan** | Include all selected primary source, even unchanged components. Revisit open findings. A changed-only review cannot confirm a fix. |

### An example across two repositories

The Orders API still writes a customer note locally. Only the support role changes in the platform repository. The agent receives the relevant F-104 history, compares it with the current access function and rechecks the local write. It explains which statements remain supported.

If the platform repository is unavailable, the local write can still be observed. Keep the old supporting citation visibly stale. Leave the prior human decision intact and record partial coverage.

Issue the [same documents](12-standard-review-documents.md#when-work-is-incomplete) for a changed review. Identify the baseline, what triggered the review and what was left unchanged. Rebuild the register and recommendations from this run’s evidence. A reference to an earlier assessment must retain its original run ID.

## What survives a retry?

A delivery retry may repeat part of the same active run. A later submission asks a new question about the current source. It cannot reuse the earlier seal, even at the same commits. Failed and cancelled runs retain their saved work but do not resume.

### Reuse a completed step within one run

1. **Match the inputs.** Keep the accepted [project plan](04-data-model.md#frozen-inputs-and-the-source-inventory), provider and exact model. Recheck public visibility and numeric repository ID when acquiring source. After [V5 seals the evidence](05-scheduling-and-recovery.md#when-does-recovery-need-github), verify the saved inventories, original excerpts, receipts and digest locally.
2. **Check the result.** Restore the [reader checkpoint or journal](04-data-model.md#review-checkpoints-and-reports) against the saved attempts. Scratch space starts empty. Reuse only validated work for this run. Never resend an uncertain model request.
3. **Commit once.** Check the [active run](05-scheduling-and-recovery.md#which-run-is-allowed-to-write) and attempt slot. Complete any pending document write without repeating inference. Repeated publication cannot add another observation, refresh a date or append another decision.

### Keep the review snapshot stable

Freeze the project revision, selected model and any [private threat document](07-public-repositories-and-local-review-data.md#inputs-for-the-primary-reviewer) at submission. Snapshot open finding versions when the scan starts. Preserve these inputs through retries. Check each target again at publication to protect newer decisions.

**Orders example** · A scan using revision 3 stays on revision 3 after a retry. A later scan uses revision 4 if that is the current revision at submission. The same source can warrant a different severity. Neither a settings change nor retry refreshes a citation by itself.

### A branch moves during a retry

Submission pinned the Orders API at `9bc71af`. A reader retry uses that commit even if the branch has advanced. If access or identity cannot be verified during acquisition, stop rather than substitute another repository or commit.

[Previous 07](07-public-repositories-and-local-review-data.md) / [Design index](README.md) / [Next 09](09-web-interface-and-api.md)
