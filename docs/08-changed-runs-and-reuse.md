# 08 — Changed runs and reuse

[Design index](README.md) / Code Security v1.20

## Which code needs another reading?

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

A delivery retry may repeat part of the same run. A later scheduled scan asks a new question about the current source. Store enough information to distinguish those operations and explain which work the service actually performed.

### Reuse a completed step within one run

1. **Match the inputs.** Recheck visibility and repository ID when acquiring source. After [V5 seals the evidence](05-scheduling-and-recovery.md#when-does-recovery-need-github), verify the saved inputs locally. Match the [file list](11-decisions-and-delivery-plan.md#g15-file-selection-and-review-order), configuration, policy, schema, `packetDigest` and [engine identity and build](03-architecture-and-standalone-review.md#testing-and-replacing-the-engine). Keep [profiles](11-decisions-and-delivery-plan.md#g14-optional-independent-verification), providers and models fixed. Never reuse results across runs.
2. **Check the result.** Reuse only a saved, validated result for that exact step. Reject output with missing citations or an incomplete required check. A timeout cannot stand in for a completed reading.
3. **Commit once.** Verify the [active execution generation](05-scheduling-and-recovery.md#which-run-is-allowed-to-write) and unit ID. A replay can reuse a validated result for the same inputs. It cannot increment the completed count again, add an observation, refresh a date or append another decision.

### Keep the review snapshot stable

Pin the threat revision on acceptance. Snapshot the project’s finding versions when the scan first reaches the head of the queue. Preserve context through retries. If a human edits the target in the meantime, the conditional write must protect that newer decision.

**Orders example** · A scan using revision 3 stays on revision 3 after a retry. Publishing revision 4 queues reassessment. A later scan uses revision 4 and the earlier F-104 history. The same source can warrant a different proposed severity. Neither publication nor retry refreshes a citation by itself.

### A branch moves during a retry

The first attempt pinned the Orders API at `9bc71af`. A reader retry uses that commit even if the branch has advanced. If access or identity cannot be verified during acquisition, leave a gap. Never substitute another repository or commit.

[Previous 07](07-public-repositories-and-local-review-data.md) / [Design index](README.md) / [Next 09](09-web-interface-and-api.md)
