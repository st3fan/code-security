# 02 — Projects, evidence and findings

[Design index](README.md) / Code Security v1.20

## Project inputs and scan coverage

Choose at least one primary repository (`scan`) and optionally add supporting repositories (`context`). Both must be public on GitHub. Only primary evidence can originate a finding. See [what stays local](07-public-repositories-and-local-review-data.md#what-stays-local) for the limits on private context and previous findings.

### Freeze what the run means

At submission the API checks public access and [freezes the plan](03-architecture-and-standalone-review.md#trace-a-manual-command), including the project revision, [file filters](11-decisions-and-delivery-plan.md#g15-file-selection-and-review-order), repository pins or explicit gaps, provider and exact model. The worker snapshots open findings for rechecks when the scan starts. Keep these inputs on [retry](08-changed-runs-and-reuse.md#what-survives-a-retry).

By default, consider the whole repository. Narrow each repository with optional `include` and `exclude` lists. Exclusions win. The same rules apply in both repository modes. A full review makes eligible text available to the reader; it does not guarantee every line was read.

**Scheduling design.** The following triggers and baseline rules are for the full v1 design. Current reviews are manual and full-scope.

| Trigger | Work and limits |
| :---- | :---- |
| **First scheduled pass, scope change or resume** | A filter change is a scope change. The next scheduled review must be full, even after a successful manual review. |
| **Daily slot** | Review changed primary repositories, pending observations and work affected by supporting code or changed assumptions. Skip only when no work remains due. |
| **Weekly full day or manual request** | Cover all in-scope inputs. The weekly run replaces the daily check. Manual requests join the same queue, even while the schedule is paused. |
| **Threat model published or retired** | Mark affected work for the next scan, even with unchanged commits. Leave observation dates and effective ratings intact. |

### Two timestamps answer different questions

`latestScan` is the most recent attempt. Only a comparable full success advances `lastCompleteScan`. After a failed or partial full scan, full coverage remains due. A comparable manual full scan can satisfy that requirement. The first scheduled scan after creation, resume or a scope change must still be full.

## From a public repository to a citation

Use only explicitly configured public GitHub repositories. The API checks [repository metadata](https://docs.github.com/en/rest/repos/repos#get-a-repository) when the list is saved. The API prepares the source inventory at submission and the worker reopens the pinned source for reading. Both acquire source over [anonymous Git](../backend/codesec/clone.py). An optional [REST token](07-public-repositories-and-local-review-data.md#what-stays-local) changes the quota only.

### One rule for primary and supporting repositories

1. **Validate the list.** Accept only repositories with public visibility. Record each numeric repository ID. A license declaration is separate from visibility. Private and internal repositories are outside v1.
2. **Confirm access.** Before each source acquisition, verify visibility and identity. Pin the branch to a full commit at submission. Retries keep that commit. Record a [gap](06-agent-led-security-review.md#how-the-backend-determines-completion) for unavailable inputs at submission. Reject a review with no readable primary. If the worker cannot verify a required pin, stop rather than substitute another source.
3. **Build the file list.** Apply the [pinned filters](11-decisions-and-delivery-plan.md#g15-file-selection-and-review-order) before requesting blobs. Save the sorted inventory. The reader chooses which eligible lines to read. Only direct line reads issue evidence IDs. Report incomplete reads.
4. **Check references.** Verify the project, run, repository, commit, path, lines and digest against code supplied to this reader. Reject unread or excluded ranges.

### When visibility changes

If a repository becomes private, disappears or changes identity, never substitute cached data for a new read. An active V5 run that already sealed its public evidence can finish the report using those excerpts. Only a [new repair comparison](05-scheduling-and-recovery.md#when-does-recovery-need-github) needs GitHub after sealing.

### What the reviewer sees

The service builds a [GitHub permalink](https://docs.github.com/en/repositories/working-with-files/using-files/getting-permanent-links-to-files) from the approved repository, full commit, file path and inclusive line range. Keep each source reference beside the statement it supports. Preserve older references as historical when their repository cannot be refreshed.

**Example** · If the platform repository stops being public after V5 seals its evidence, that review can still cite the pinned access rule. The next review cannot borrow the earlier seal.

## Code evidence for every claim

A reviewer must be able to select a factual claim and open the project code that establishes it. Use the smallest location that shows the behaviour. If one fact requires several sources, cite every necessary location, including those in other project repositories.

V5 binds a cited excerpt to its pinned repository, role, path, lines and digest. The richer location types and `SourceClaim` examples below describe the full design.

### Choose a location that fits the claim

| Scope | What the reviewer opens |
| :---- | :---- |
| `lines` | A statement or a short range. For a single line, set `startLine` and `endLine` to the same number. |
| `function` | The named function or method. Supply its name in `label` and the lines covering the relevant definition. |
| `section` | A coherent block, such as one branch of a function. Supply a descriptive `label` and its exact boundaries. |
| `file` | The entire file, from line 1 through the last line. Use this only for a file-wide observation after reading the complete file. |

Every location includes the repository, branch, full commit, path, scope, inclusive one-based lines and permalink. A name alone can be ambiguous. Keep the line range even for a named function. A file path alone cannot substantiate a claim about one branch.

### Bind the fact to the code

1. **Separate the facts.** Each `SourceClaim` carries `id`, `text` and one or more `evidenceIds`. A finding or queued observation must have a current claim in a primary repository. Supporting code can establish additional facts. Every factual assertion in the title or narrative must match a claim. Keep assumptions and advice separate.
2. **Validate the links.** Resolve every ID within the current run. Require a matching read at the pinned commit. The service checks the location. The agent checks the meaning, with a [second reading](06-agent-led-security-review.md#when-a-second-reading-is-required) where required. A valid link to unrelated code fails this test.
3. **Limit the conclusion.** To report an omission, cite the code where the behaviour would be expected and state the bounds of the review. Reading one function cannot establish an absence throughout the project. Withhold any claim that has no source support.

**Orders** · On R-91, C1 cites E1 for the local write and C2 cites E2 for permission. Neither establishes delivery. On R-92, E2 is historical. Keep C1 and qualify possible exposure. If no supported concern remains, hold the draft internally. See the [structured example](06-agent-led-security-review.md#the-structured-proposal).

## How the threat model changes severity

V5 discovers observations without the private threat model. If the project has a saved threat model and the review finds observations, the worker sends both to the selected model in a separate request. The model links observations to relevant sections and indicates how the assumptions affect impact. These links can inform classification, never establish a fact about the code. The Orders example shows which conclusions would change if an assumption were wrong.

### Same code, different deployment assumptions

| Section reference | Interpretation for Orders | Review consequence |
| :---- | :---- | :---- |
| `T3-data` | Revision 3 describes synthetic preview orders. | The agent proposes Low for the limited impact under that assumption. |
| `T4-data` | Revision 4 describes real customer orders. | Revisit F-104. The old impact estimate depended on synthetic data. |
| `T4-support` | The document describes support access to shared logs. | E2 establishes a permission. Actual deployment and delivery remain uncertain. |
| **Redaction** | The stated design expects a filter. | State the assumption. If the source contradicts it, identify the conflict. Do not assume the filter runs. |

When a revision is published or retired, flag affected work for the next agent review. If the affected scope is unclear, revisit the entire project. The revision itself creates no code observation and changes no effective rating.

### Keep severity and confidence separate

Explain the asset, conditions and impact in the stated environment. Severe direct exposure of a critical asset may warrant Critical. Plausible disclosure of sensitive data may be High, a bounded effect Medium and a demonstrably narrow consequence Low. Use Informational when no direct security impact is established. Confidence measures the support for the claim.

In Orders, a human set High after revision 4. The next agent review must explain the difference from the earlier Low estimate and identify the unresolved delivery question. It cannot treat the human rating as proof of exposure.

**Without a threat model** · State missing assumptions. The proposed [Needs Review](06-agent-led-security-review.md#when-an-observation-needs-a-severity) queue would handle supported claims awaiting a human rating. V5 assigns one of the five severities to every observation. Never default to Low.

## Finding identity and lifecycle

The service compares fresh observations with earlier findings after independent discovery. It decides which identity to update, so an old ID in the agent’s explanation cannot force a match. Only a [separate repair check](06-agent-led-security-review.md#how-the-agent-verifies-a-fix) can send eligible prior concerns to the model.

### Link the observation to an identity

Match within project and numeric repository ID. A finding keeps the ID assigned at its first sighting. Never match by run-local observation number, title, line offset, severity or commit ID. Keep ambiguous matches separate for review.

The [matcher](../backend/codesec/findings.py) accepts a one-to-one match when the concern type, cited repository roles, paths, excerpt digests and descriptions of current and expected behavior agree. A whole-file citation alone could refer to several concerns. Changed wording or excerpts can therefore leave separate candidates on the same path. This conservative rule can overcount until the relationship is settled.

The following lifecycle includes planned human decisions and scheduled reviews as well as automatic rechecks.

| Previous state | What the next review should do |
| :---- | :---- |
| **Open and unchanged** | Record the current observation once. Preserve the first-seen date, human decisions and finding ID. |
| **Open with changed assumptions** | Reassess the impact using the new revision. Explain the difference. Preserve any human rating until an explicit decision. |
| **Absent from a scan** | Leave status unchanged unless an explicit recheck verifies a fix or removal. Show any gap without advancing the last sighting. |
| **Verified fix or removal** | Resolve automatically. Keep the finding visible outside open counts, with a separate resolution date, reason, scan and evidence. |
| **Confirmed recurrence** | Reopen the same finding automatically. Keep its first sighting and prior resolution. |
| **Dismissed or duplicate** | Preserve the decision and rationale. Surface materially changed evidence or an ambiguous identity for reconsideration. |
| **Accepted risk** | Revisit on the recorded review date or when assumptions change. The review reminder leaves the resolution intact. |

### What to revisit after a change

Record which source references support each decision. If a shared definition changes, revisit affected consumers. Incomplete relationships widen the review or create an explicit gap. See [the daily review rules](08-changed-runs-and-reuse.md#which-code-needs-another-reading).

Each weekly full review reads the eligible source again. A reused step within a retry cannot advance `lastSeenAt`. Only a new observation from a later reading can do so.

## The finding record and its history

Current [project findings](04-data-model.md#project-finding-storage-in-the-current-worker) link sightings and resolutions to immutable reports. This example shows the proposed [finding record](04-data-model.md#the-current-finding-and-its-event-history) with human ratings and a current assessment.

```json
{
  "_id": "F-104", "projectId": "orders", "version": 7,
  "status": "Open", "severity": "High", "reviewState": "reviewed",
  "assessmentId": "A-04", "primaryEvidenceId": "E1", "stale": true
}
```

| Field | Rule |
| :---- | :---- |
| `id`**,** `projectId`**,** `version` | Keep the finding ID stable. Every visible change increments its version once and appends the corresponding event. The project configuration has a different counter. |
| `severity`**,** `reviewState` | Effective severity is Critical, High, Medium, Low or Informational. An initial model rating is `provisional`. A pending change sets `proposed` and preserves the effective rating. A human rating, including at promotion, sets `reviewed` and clears the pending change. |
| `assessment`**,** `primary` | Include the narrative, confidence, unknowns and [claims with code references](#code-evidence-for-every-claim). Link the primary location to a current claim when publishing. Preserve prior assessments and human decisions. |
| `status`**,** `resolution` | Open requires a null resolution. Link a verified fix or removal to its run. Reopening clears the active resolution and keeps its history. |
| `stale`**, observation dates** | A new observation refreshes `lastSeenAt`. A stale supporting reference can coexist with a current primary observation. Preserve `firstSeenAt`. |

### If the model cannot finish

Follow the [retry policy](05-scheduling-and-recovery.md#retry-policy-and-observable-outcomes). If a required stage fails, keep accepted evidence and saved work without publishing a report or changing project findings. A review that does publish can still have [coverage gaps](06-agent-led-security-review.md#how-the-backend-determines-completion).

### Verification and resolution are separate

The service applies a verified fix or removal when publishing the scan. A missing report, merged pull request or empty observation list alone cannot change status. The proposed finding detail would show the latest [explicit recheck](06-agent-led-security-review.md#how-the-agent-verifies-a-fix) under `verification`.

[Previous 01](01-product-scope-and-decisions.md) / [Design index](README.md) / [Next 03](03-architecture-and-standalone-review.md)
