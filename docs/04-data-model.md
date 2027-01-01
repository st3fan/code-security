# 04 — Data model

[Design index](README.md) / Code Security v1.20

## From a project to a review result

A project owns its settings and review runs. A run freezes its inputs and records work against them. An observation belongs to one run. The corresponding [issue identity](#one-identity-across-repeated-observations) can persist across many runs.

**Reading this chapter.** The diagrams and Orders examples describe the full v1 design, including proposed revision history, scheduling, coverage units and human triage. For current storage, see the [project catalog](#project-configuration-and-revision-history), [V5 checkpoints](#review-checkpoints-and-reports), [report publication](#publishing-a-review) and [project findings](#project-finding-storage-in-the-current-worker). This version requires [fresh MongoDB and Temporal state](#schema-ownership-and-migrations).

![A project owns revisions and runs. Each run plans review units that can yield observations.](images/project-and-run.png)

<details>
<summary>Mermaid source</summary>

```mermaid
erDiagram
    PROJECT ||--|{ PROJECT_REVISION : retains
    PROJECT ||--o{ THREAT_REVISION : retains
    PROJECT ||--o{ RUN : owns
    PROJECT_REVISION ||--o{ RUN : configures
    THREAT_REVISION o|--o{ RUN : informs
    RUN ||--o{ REVIEW_UNIT : plans
    REVIEW_UNIT ||--o{ OBSERVATION : yields
```

</details>

### How to read the model

Each arrow gives the number of records at its destination for one record at its origin. A project starts with one configuration revision. A run can have zero units while queued, after a planning failure or when it performs administrative work.

| Start here | Question |
| :---- | :---- |
| [**Project and revisions**](#project-configuration-and-revision-history) | Which configuration, repositories and threat assumptions did this run use? |
| [**Run and work plan**](#run-identity-and-execution-state) | What was pinned, attempted, completed or left unresolved? |
| [**Identity and finding**](#one-identity-across-repeated-observations) | Did the reviewer see the same issue again? What changed? |
| [**Review documents**](#review-documents) | Which evidence, decisions and limitations explain the summary and recommendations? |
| [**Review checkpoints**](#review-checkpoints-and-reports) | Which records let a worker continue from the last accepted turn? |
| [**Persistence**](#mongodb-persistence-and-concurrency) | Which facts are embedded, referenced, versioned or indexed? |

## One set of Pydantic domain models

The worker and API share [Pydantic domain types](../backend/codesec/domain.py) for IDs, requests, references and dates. An adapter may change the shape a consumer receives. The following table illustrates the proposed triage contract using the [Orders example](#two-outcomes-from-one-partial-review).

### Who owns each value?

| Boundary | Example from the Orders review |
| :---- | :---- |
| **Agent output** | `ReviewProposal` contains claims, evidence IDs and a proposed severity. Reject extra fields such as a status or a command to resolve a finding. |
| **Service** | Bind the project, run, inputs and verification policy. Determine which checks are required, validate evidence and state, and choose the route for each `ReviewRecord`. |
| **MongoDB** | Store the schema version. Map identifiers to database keys and times to UTC dates. Rebuild and validate the domain values when reading. Keep database bookkeeping out of API responses. |
| **Local API** | `ReviewObservation` exposes the queue item and its assessment. Reuse `SourceClaim` unchanged. Resolve its evidence IDs to the verified code locations that the reviewer can open. |

### Keep validation consistent

Project IDs use lowercase letters, digits and hyphens, start with a letter or digit and have at most 63 characters. Run, finding, observation and evidence IDs use a shared 80-character limit. Reject incompatible values at entry. Never truncate or silently rename an ID.

Shared narrative fields require visible text and allow up to 1,200 characters. Each list of unknowns or missing evidence allows eight distinct entries. Promoting O-27 sets the finding’s effective severity. The original proposal retains its null severity.

### Make contract changes visible

Generate internal [JSON Schema from Pydantic](https://docs.pydantic.dev/latest/concepts/json_schema/) and OpenAPI from the routes. Review [contract](#schema-ownership-and-migrations) and [fixture changes](11-decisions-and-delivery-plan.md#g10-canonical-models-and-shared-fixtures) together.

**O-27** · The queue item, stored record and HTTP response all describe the same observation. The response expands E5 and omits the internal routing decision. The text, confidence and evidence identity must survive unchanged.

## Project configuration and revision history

**Local MVP.** The [project catalog](../backend/codesec/project_catalog.py) keeps one current `projects` document per project. Its `_id` is a BSON ObjectId. The public project ID is a fixed, unique `slug` reserved even after archiving. The document holds a display name, revision starting at 1, archive flag, optional private Markdown threat model and ordered repositories with numeric GitHub IDs, branches, modes and file rules. Runs and reports stay separate. The MVP does not keep a revision for every unused edit.

Project runs store the ObjectId in `runs.projectId`. Manual queue slots use the same ObjectId. Never infer ownership from a slug, run ID prefix or current repository membership. A [synthetic fixture](03-architecture-and-standalone-review.md#synthetic-fixtures) without a project stores null and cannot update project findings.

**Full revision design.** The examples below use string IDs and describe a separate history of every configuration change. The API accepts project commands. The application commits each change as a new `ProjectRevision` and moves one mutable `ProjectHead` forward. The read model `Project` joins them and expands its run references into summaries.

### What changes and what stays fixed

| Record | Fields and ownership |
| :---- | :---- |
| `ProjectHead` | `_id` is the project string ID. `version` identifies the active revision. Start at 1. The backend increments it on configuration or threat changes. Run activity never consumes a configuration version. |
| `ProjectRevision` | Key by `projectId` and `version`. Keep the name, ordered repositories with matching numeric IDs, schedule, verification settings, active threat revision and schedule revision. Preserve earlier versions. |
| **Schedule** | `dailyAt` is a local HH:MM string. `timeZone` is an IANA name, `fullDay` a weekday and `paused` a Boolean. Creation requires all four. Pausing clears `nextRunAt`. |
| **Verification** | `enabled` defaults to false. A named profile is optional when enabled. An omitted PATCH field retains the existing setting. An explicit object replaces it. |
| **Scheduler state** | Start `sequence` at 0. The next run gets a new sequence. `scheduleRevision` changes only with schedule or scope. A newly created project owes its first scheduled full review. |

### ProjectHead after R-92

```json
{
  "_id": "orders", "version": 5, "scheduleRevision": 1, "sequence": 92,
  "nextRunAt": "2026-12-20T03:00:00Z", "outstandingRunId": null,
  "latestScanId": "R-92", "lastCompleteScanId": "R-91", "fullDue": false,
  "nextScheduledFull": false
}
```

R-92 is the latest attempt. R-91 remains the comparable baseline. R-92 used changed scope. A **full** run that failed or left coverage gaps would set `fullDue`. The separate `nextScheduledFull` flag survives a manual success.

**Write conflict** · Compare the submitted `expectedVersion` to the current head inside the [transaction](#what-must-survive-a-restart). A version mismatch cannot create a revision or move a deadline.

## Repository and threat model revisions

A project can include several primary and supporting repositories. Embed their settings in the immutable project revision. A branch describes the intended source. The actual commit belongs to the run.

| Value | Required fields and rules |
| :---- | :---- |
| `Repository` | `repository` is an owner/name string, `branch` is the requested branch and `mode` is `scan` or `context`. Require a primary. Identify each public repository by its numeric ID, even after a rename. |
| **File selection** | `include` and `exclude` are optional arrays of patterns, both empty by default. Apply [the same rules](11-decisions-and-delivery-plan.md#g15-file-selection-and-review-order) at submission and when the worker acquires the source. Preserve the requested patterns and the actual selected list separately. |
| `RepositoryCheck` | Keep the requested repository, mode and branch, plus `commit`, `outcome` and a nullable diagnostic. A failed lookup can leave the commit null. Never copy the previous commit into a failed check. |
| `ThreatModel` | Append an immutable revision for each publish or retirement. Store a UTC timestamp, the resulting project version and the ID of the reassessment. Publishing requires a matching project version. |

### Orders changes its assumptions

```json
{
  "projectId": "orders", "revision": 4,
  "markdown": "Production uses real orders. Support can read shared logs.",
  "createdAt": "2026-12-14T16:00:00Z", "projectVersion": 5,
  "reassessmentRunId": "R-86"
}
```

Revision 4 belongs to project version 5. Reassessment R-86 marks affected work without calling the model. R-92 pins revision 4. An older run already accepted under revision 3 retains that input on retry.

### Retirement and absence

A project with no model has a null active revision. A retirement writes a new revision with `markdown: null` and clears the active pointer. Preserve the earlier Markdown for historical decisions. Missing optional context is valid. Losing an already pinned revision leaves an explicit gap.

## Run identity and execution state

A run is one accepted request. A delivery, an attempt and a review unit have different lifetimes. The same run can receive a duplicate delivery, survive a process restart and complete across several attempts.

### Scan document and Workflow result

For a scan, the `runs` document is the scan document. Its `_id` is the application's `runId`, independent of Temporal's execution IDs. The `HostedScan` Workflow takes a `ProjectJob` for the frozen project, even for one repository. It returns only a `ScanRef`, for example `{"runId":"R-92"}`. A caller can resolve this reference in MongoDB after the Workflow history expires.

Keep the scan state, timestamps, pinned input references and links to generated documents on the scan. Do not embed results. Link each output as it becomes available, including progress, inventory, coverage, register and individual report documents. Use linked manifests for growing sets such as observations and evidence. Even a failed scan must link to every output it saved. A missing output is distinct from a linked, empty result.

The proposed API would assemble the public values below from the scan and its linked records. Counters, findings and coverage in an API response do not require copies in the scan document.

### Public values and internal control

| Value | Meaning |
| :---- | :---- |
| `RunSummary` | Global `id`, `projectId`, `kind`, `trigger`, `scope` and `state`. Require `requestedAt`. Start, finish, message and the two result counters can be null. Zero means the count is known. |
| `Run` | Add `projectVersion`, nullable `threatModelRevision`, repository checks, verification setting, analyzers and coverage. A reassessment has assessment scope, null verification settings and null coverage. |
| `RunControl` | Store the project sequence, Temporal Workflow ID, execution generation, plan revision, inventory and budget references. Scheduled runs also carry the schedule revision and first and last covered slots. Temporal tracks Activity attempts and heartbeats. |

### RunSummary for a finished review with coverage gaps

```json
{
  "id": "R-92", "projectId": "orders", "kind": "scan", "trigger": "schedule",
  "scope": "changed", "state": "complete",
  "requestedAt": "2026-12-19T03:00:00Z", "startedAt": "2026-12-19T03:00:00Z",
  "finishedAt": "2026-12-19T03:04:00Z", "newFindings": 0,
  "newObservations": 1, "message": "Could not refresh demo/platform."
}
```

Start `queued`, then enter `running` on the first valid claim. A capacity wait consumes no model attempt. An unstarted request can go directly to `skipped`. Started runs end `complete` or `failed`. Record coverage separately. A complete scan can have gaps.

For a manual cancellation, `cancelRequestedAt` records the first accepted request. With `running` it means cancellation is pending. With `skipped` it means cancellation before start, and with `failed` it means a started scan stopped. Never infer user cancellation from the state alone.

**One writer** · Check the active execution generation and plan revision before accepting a result. A late reply cannot alter a terminal run. A fresh review gets a new ID even if every commit is unchanged.

## Frozen inputs and the source inventory

At submission the API saves a [`ProjectPlan`](../backend/codesec/project_plan.py) in `project_plans` and the pinned inventories in `project_inventories`, keyed by run and numeric repository ID. The plan binds the project revision, repository settings and pins or problems, provider revision, endpoint, protocol, exact model ID, reasoning setting, five-level severity scale and optional CWE MCP endpoint. The worker freezes open finding versions when the scan starts. Retrying the same run preserves both snapshots.

If the project has a threat model, the API saves its Markdown in `project_contexts` and records `threatRef` and `threatDigest` in the plan. The worker verifies the run, project, revision and document digest before sending the text to the selected review model. The job contains no private Markdown.

The plan records `reviewVersion: 5` for provenance. `ProjectRequest.planDigest` covers this [internal version](03-architecture-and-standalone-review.md#the-review-engine-contract), so the job identifies the exact plan without exposing a review version in the API.

The full design models additional context and component assignments as follows:

| Record | What the host retains |
| :---- | :---- |
| `ReviewInputs` | Bind project, run, project version, threat revision, prior summaries, verification setting, repository outcomes and inventory ID. |
| `PriorFinding` | A project-scoped finding ID and positive version, status and bounded summary. Pass only the relevant subset to a unit. Put only IDs and versions in `Binding.priorFindings`. |
| `InventoryFile` | One row per known path and repository in this inventory. Store the commit, selection, reason, position, content digest and component IDs. A missing repository is a failed check, without invented paths. |
| `ReadReceipt` | Record the exact run, unit, numeric repository ID, location, span digest and evidence ID. Check each claim against the spans actually supplied to its reader. |

### InventoryFile for the export component

```json
{
  "inventoryId": "INV-92", "repositoryId": 101,
  "commit": "9bc71af777777777777777777777777777777777",
  "path": "internal/exports/audit.go", "selection": "selected",
  "reason": null, "position": 0,
  "digest": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
  "componentIds": ["exports"]
}
```

Positions start at zero after selection and sorting. Excluded or ineligible paths have no dispatch position. A required but unread file remains in scope. A null digest signals unavailable content. The example uses a synthetic digest.

### Granularity and retries

Keep inventory rows and read receipts outside the run document. Preserve relative paths and selected positions even when units finish in another order. A map assignment does not prove a read. Reconcile both at [finalization](06-agent-led-security-review.md#how-the-backend-determines-completion).

## Data exchanged with the review engine

The [current contract](03-architecture-and-standalone-review.md#the-review-engine-contract) binds the `ProjectRequest` to the frozen plan by digest. The reader produces a `ReviewInput` with coverage, original excerpts and evidence IDs. The worker checks structured edits against those originals, then validates the final `ReportProposal` against the saved assessment. The messages below describe proposed component-level planning and independent checks, not additional V5 stages.

| Message | Shape and constraints |
| :---- | :---- |
| `MapRequest` | Run and inventory IDs, a scoped context reference and a digest of the exact input. The host resolves the reference. |
| `MapProposal` | Inventory ID, arrays of components and links, and unresolved questions. Each component names its responsibility and file positions. Each link connects two known components with evidence IDs. |
| `UnitRequest` | Run ID, unit ID, kind, input digest, subject, question, required input references and permitted context. An independent check receives a fresh context without earlier verdicts or a proposed rating. |
| `UnitResult` | Echo run, unit, kind and digest. The answer type follows the kind. The host checks these values against the active unit before accepting any answer. |

### UnitRequest for an existing finding

```json
{
  "runId": "R-92", "unitId": "U-3", "kind": "recheck",
  "inputDigest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "subject": "F-104", "question": "Can the original claim be rechecked?",
  "requiredInputs": ["demo/orders-api", "demo/platform"],
  "contextRef": "CTX-92-3"
}
```

### Three unit kinds

**Component** returns a `ComponentAnswer` with a `ComponentReview` and zero or more proposals. Its result is consistent, conflict or incomplete. A component with no proposals can still finish.

**Recheck** returns a `FixVerification` about the original claim. **Independent check** returns an `EvidenceCheck` about one proposed claim. They answer different questions. A checker verdict cannot mark a repair verified.

**Boundary test** · Reject an answer for another unit, another digest or a different kind. Keep the gap visible. Mapping and progress signals never add a fourth coverage category.

## Work units, coverage and resource use

The proposed [unit accounting](06-agent-led-security-review.md#how-the-backend-determines-completion) measures coverage over distinct required units. Each unit belongs to exactly one run and keeps its identity across retries.

### ReviewUnit with a saved answer and a gap

```json
{
  "runId": "R-92", "unitId": "U-3", "kind": "recheck",
  "inputDigest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "planRevision": 1, "subject": "F-104",
  "question": "Can the original claim be rechecked?",
  "requiredInputs": ["demo/orders-api", "demo/platform"], "state": "gap",
  "resultRef": "FV-92",
  "gapReason": "F-104 requires demo/platform, which was unavailable."
}
```

U-3 records the inconclusive answer as FV-92. Its required supporting read failed. The host retains the answer for the reviewer and awards zero completed rechecks. Losing uncertainty during storage would make the final report misleading.

| Value | Calculation and lifetime |
| :---- | :---- |
| `ReviewUnit` | Use `runId` and `unitId` as the key. Save the plan revision, kind, subject, question, input digest, required inputs and state. Start pending. A finished unit has a validated result. A gap requires a reason. |
| `ReviewCoverage` | Each `ReviewCount` holds nonnegative completed and required counts. Sum components, rechecks and independent checks. At finalization require one `ReviewGap` per unfinished unit. Disabled checks count as 0/0. |
| `ReviewBudget` | Freeze the deadline, source byte, call and token limits, and any optional dollar ceiling on first execution. Reserve capacity before parallel work. A retry shares the remaining allowance. |
| `Usage` **and** `Progress` | Measure bytes, calls, tokens, elapsed milliseconds and cost by run. Use null when cost is unknown. An event carries run, optional unit, time and kind. Derive progress from durable results after restart. |

**R-92** · Components 2/2, rechecks 0/1 and checks 1/1 give [3/4](09-web-interface-and-api.md#reading-coverage-from-the-api). Before planning, after a planning failure, on a skipped run or during reassessment, coverage is null.

## Proposals and immutable review records

In the proposed triage model, one component review can produce several proposals. The service validates each proposal and assigns a stable output slot within its unit. This prevents a retry from duplicating the first proposal or dropping the second.

### Four distinct responsibilities

| Record | Fields and constraints |
| :---- | :---- |
| `ReviewProposal` | Engine output. Keep summary, remediation, exposure, rationale, confidence, proposed severity, unknowns, claims and evidence IDs. For an unrated queue case include `unratedReason` and `informationNeeded`. The engine cannot set status. |
| `Binding` | Host context. Identify project, run, observation, evidence and policy revisions, threat revision, prior finding versions and packet digest. A write target supplies finding ID and version together. Both are null for a new case. |
| `EvidenceCheck` | Optional second opinion. Store the exact claim, verdict, reason, evidence IDs and missing inputs. Pin the verification setting and `checkRequired` on the binding. A null check never means supported. |
| `ReviewRecord` | The proposed record freezes the binding, proposal, nullable check and route. A `ReviewEnvelope` adds run ID, unit ID and slot around that record for storage. |

### Example of an independent verdict

```json
{
  "verdict": "supported",
  "claim": "The export audit log records the customer email address.",
  "reason": "E5 shows the email field in the audit entry.",
  "evidenceIds": ["E5"], "missing": []
}
```

### Which results become visible?

A supported rated proposal may follow `propose`. A supported but unrated case can follow `queue`. A valid draft with insufficient support follows `hold`. Contradictory evidence can produce `refuted`. Preserve the reasons. Reject malformed inputs before creating a record.

**Identity rule** · Every binding has an observation ID. Its presence alone creates neither a visible queue entry nor a finding. Only [the service](06-agent-led-security-review.md#from-a-draft-to-a-review-decision) routes a validated record.

## Assessments, claims and evidence

An assessment freezes the explanation at a point in time. Store its narrative, claims and evidence together. A finding or pending item points to the applicable assessment. A later assessment gets a new ID instead of editing old evidence in place.

| Type | Required values and relationships |
| :---- | :---- |
| `Assessment` | ID, nullable threat revision, summary, remediation, exposure, rationale, confidence, nullable proposed severity, unknowns, claims and evidence. Keep 1–12 claims. Confidence can be Unknown outside publication and the queue. |
| `SourceClaim` | ID local to this answer, nonblank text up to 1,200 characters and 1–12 distinct evidence IDs. The same ID in a different assessment is a different claim. |
| `Evidence` | Local ID, original run ID, freshness, location and a short statement of what the code supports. Historical evidence remains visible and cannot support a current fact. |
| `Location` | Repository, branch, full commit, relative path, scope, inclusive start and end lines and source URL. A function or section can have a label. Even file scope must identify a range. |

### The claim in assessment A-05

```json
{
  "id": "C5",
  "text": "The export audit log records the customer email address.",
  "evidenceIds": ["E5"]
}
```

C5 cites E5, which belongs to R-92. The evidence points to lines 18–22 in `internal/exports/audit.go` at the reviewed commit in `demo/orders-api`. The location supports the fact about the write. It does not identify the readers or establish retention.

### Checks before publication

Resolve each evidence ID inside the assessment or verification. Compare its location against the matching [read receipt](#frozen-inputs-and-the-source-inventory). Reject duplicate claim IDs, out-of-range lines, unknown evidence, stale support and references to unread files. A claim spanning repositories must cite the code establishing the connection.

**Keep past decisions legible** · In A-04, C1 cites current E1. E2 still points to R-91 and is historical. It cannot silently become evidence for C1 when R-92 failed to refresh the supporting repository.

## One identity across repeated observations

An observation records a sighting. An identity groups related sightings inside one project. A review item tracks an unresolved rating decision. A finding tracks the issue after it has a severity.

![An identity groups observations and links a review item or finding to its history.](images/finding-history.png)

<details>
<summary>Mermaid source</summary>

```mermaid
erDiagram
    IDENTITY ||--|{ OBSERVATION : groups
    IDENTITY ||--o| REVIEW_ITEM : tracks
    IDENTITY ||--o| FINDING : identifies
    FINDING o|--|| ASSESSMENT : currently_uses
    FINDING ||--|{ FINDING_EVENT : records
    FINDING ||--o{ FIX_VERIFICATION : receives
```

</details>

### A pending case first seen on R-92

```json
{
  "id": "O-27", "projectId": "orders", "identityId": "I-27", "runId": "R-92",
  "unitId": "U-2", "slot": 0, "assessmentId": "A-05",
  "seenAt": "2026-12-19T03:04:00Z"
}
```

`Identity` I-27 keeps the project, numeric repository ID, matcher version, match key and nullable finding pointer. [Match by stable context](02-projects-evidence-and-findings.md#finding-identity-and-lifecycle). A line move alone cannot create a new issue. Uncertain matches need review.

`ReviewItem` O-27 starts pending at version 1. Keep its first run ID, current assessment ID, first and last observation times, stale flag and nullable finding ID. A new sighting can update the same item. A run filter uses the linked observations, even when the item first appeared earlier.

`ReviewEvent` records the item ID, version, timestamp, action, note and linked finding when applicable. Promotion, dismissal or a later supported rating removes the item from the pending list. Deferring performs no write.

**Cardinality** · A retired queue item can coexist with a finding for the same identity. Keep the link and all earlier review events. Never create a second pending item on redelivery.

## The current finding and its event history

A finding is the mutable head of an issue’s history. Its global ID survives moves, repeat scans, resolution and reopening. The application owns changes. A model response cannot overwrite a human rating.

### FindingState after R-92

```json
{
  "_id": "F-104", "projectId": "orders", "version": 7,
  "title": "Customer notes in the order service log", "severity": "High",
  "status": "Open", "category": "Sensitive information in logs",
  "cwe": "CWE-532", "reviewState": "reviewed",
  "firstSeenAt": "2026-12-11T03:00:00Z",
  "lastSeenAt": "2026-12-19T03:04:00Z", "stale": true, "resolution": null,
  "identityId": "I-104", "assessmentId": "A-04", "primaryEvidenceId": "E1",
  "verificationRunId": "R-92", "severityRank": 1
}
```

| Field group | Behaviour |
| :---- | :---- |
| **Identity and time** | Link one project and identity. Keep `firstSeenAt` fixed. Only a later observation moves `lastSeenAt`. Start `version` at 1. Each visible change advances it once. |
| **Rating** | `severity` is the effective rating. `severityRank` sorts Critical, High, Medium, Low, Informational as 0–4. `reviewState` is provisional, proposed or reviewed. A pending proposal leaves the effective rating intact. |
| **Evidence** | Reference the current assessment and primary evidence ID. `stale` describes freshness independently of status. The optional verification pointer identifies the latest recheck. |
| **Resolution** | Open requires null. Resolved requires a reason, note and timestamp plus any [required proof](#verification-and-resolution-are-separate). Reopening clears the active resolution and keeps its event. |

### FindingEvent is append-only

Store `findingId` alongside an `Event`. Each event has its own ID, UTC time, source, action, version, nullable note and request ID, and an array of field changes with before and after values. Source is request, scheduler or analysis. Return the newest version first.

**Example** · EV-104-7 records a change in `stale` from false to true after the supporting read failed. It leaves the High rating and Open status unchanged.

## Verification and resolution are separate

A recheck answers whether the original claim still holds. A resolution records why the finding closed, either automatically on verified evidence or through a separate human decision. An independent second reading evaluates one proposed claim. These records have different owners and lifetimes.

### Compact FixVerification example for R-92

```json
{
  "outcome": "inconclusive",
  "explanation": "The supporting repository was unavailable.",
  "claims": [{
    "id": "C1", "evidenceIds": ["E1"],
    "text": "The order service writes customer notes to its local log."
  }],
  "evidenceIds": ["E1"],
  "missing": ["Current access rules in demo/platform."]
}
```

The `VerificationRecord` adds project, run, finding and version, unit, input digest and cited evidence. Preserve at most one result per project, finding and run. Keep the internal answer’s evidence IDs. The API expands them into evidence and adds `runId`.

### What a resolution requires

| Reason | Additional conditions |
| :---- | :---- |
| `fixed` or `no-longer-present` | Link the later comparable full run that verified the repair or removal. Revalidate coverage and evidence at publication and resolve automatically. A pull request link alone is insufficient. |
| `accepted_risk` | Require a future UTC date in `reviewOn`. A due reminder changes neither finding status nor version. |
| `duplicate` | Require `duplicateOf` to identify a different finding in the same project. Preserve the original identity and history. |
| `false_positive` **or** `other` | Require a nonblank explanation. Omit fields specific to other reasons. |

A `still_present` result records current evidence. An `inconclusive` result names the blocker. Neither permits resolution as fixed. A confirmed recurrence reopens a previously repaired or removed finding under its original ID.

**Keep proof stable** · A resolution points to the exact run that verified it. Later rechecks can change the latest verification pointer without changing that historical decision.

## Review checkpoints and reports

V5 stores progress and evidence separately from the report. An interrupted run can have accepted reader turns without a sealed input, or a sealed input without a published report.

The worker writes `hosted_runs.session.version` when it creates the first checkpoint. Before resuming a read or replaying accepted edits, it validates the checkpoint and the frozen plan against the current review version. A missing or mismatched version stops the run before another model call.

| Collection | What the worker saves |
| :---- | :---- |
| `hosted_runs` | Accepted job, reader checkpoint, attempt reservations and acknowledgments, usage, stage timings, progress and the sealed `inputRef` once available. |
| `review_input_files` | Original excerpts and receipts by run, numeric repository ID and path. Retain every accepted read, even if later skipped or never cited. |
| `review_inputs` | The [seal](../backend/codesec/review_inputs.py) binds the ordered evidence, coverage and scope to the run, with counts and a digest. Incomplete reads cannot substitute for a sealed set. |
| `review_turns` | Validated edits keyed by run and attempt slot. The [journal](../backend/codesec/reviewer_v5/journal.py) checks them against the saved attempts when resuming. |

The worker saves originals with the reader checkpoint and commits each accepted edit with its attempt and progress. [Recovery](05-scheduling-and-recovery.md#when-does-recovery-need-github) does not depend on scratch files or raw model prompts and responses.

### Review documents

Every published run has one set of 15 [`ReportDocument`](../backend/codesec/report.py) records. The [document catalogue](12-standard-review-documents.md#what-a-reviewer-receives) fixes the keys. The worker owns IDs, counts and validation results. Narrative text may use Markdown. Never recover relationships or counts by parsing prose.

| Record | Data and constraints |
| :---- | :---- |
| `Progress` and `Section` | Record the request, prompt revision, outcome, missing inputs and omissions. Each assessment section links strengths and limitations to a chapter and its evidence IDs. |
| `Register` and `Reconciliation` | The register binds concerns to chapters and the sealed input. A separate [disposition](12-standard-review-documents.md#from-a-chapter-to-a-decision) links each entry to canonical observations or explains its exclusion. |
| `Index` and `Groups` | Each canonical item has an observation, rating, group and relationship links, plus any CWE result. Preserve duplicate links and distinguish group membership from prerequisites. |
| `Backlog` and `Summary` | One ordered recommendation per canonical observation. Count observations, duplicates and groups separately. Derive the severity, confidence, value and effort breakdowns from canonical ratings. |
| `Validation` | Record the method, result, counts and problems for structure, integrity and completeness. Keep [report validation](12-standard-review-documents.md#how-to-check-a-report) separate from source coverage. |

For example, this reconciliation row links a concern from the controls chapter to OBS-001. In the full triage design that concern would also lead to [O-27](#a-pending-case-first-seen-on-r-92).

```json
{
  "registerId": "REG-001", "disposition": "documented",
  "observationIds": ["OBS-001"],
  "rationale": "Linked to the proposed decision.", "followUp": null
}
```

Preserve assessment notes, evidence and limitations even when no concern produces an observation. A missing historical report cannot be reconstructed from today’s finding state.

## MongoDB persistence and concurrency

Use one [async PyMongo client](https://www.mongodb.com/docs/languages/python/pymongo-driver/current/reference/migration/) per process and event loop. Use a replica set from the first MVP for [multi-document transactions](https://www.mongodb.com/docs/manual/core/transactions/). The [development setup](guide.md#local-development) has one member and provides no redundancy. Temporal stores execution history separately.

### Publishing a review

Store each generated document separately and commit its [scan link](#scan-document-and-workflow-result) in the same MongoDB transaction. The worker first saves the seven assessment chapters in `report_sections` and the register in `report_entries`, keyed by run and document key. The register links the same sealed `inputRef` as the worker checkpoint. Each document must fit in a BSON record.

Validate the frozen set of records against the [13-document catalogue](12-standard-review-documents.md), including the register, citations, counts and gaps. Commit the remaining `report_entries`, one `project_reviews` manifest, the terminal run update and any finding changes together. A retry returns the matching committed result. Reject conflicting content for the same key. Never modify a published record.

The API loads that manifest and its referenced records, rebuilds the Pydantic report and returns JSON. It needs no files, workflow history or inference. Before publication, show progress and known gaps. Missing records are an integrity error, never an empty findings list.

### Project finding storage in the current worker

The worker creates `finding_tracking` when it first publishes a completed project review, even when that scan found nothing. Keep its `startRunId` as later publications advance the project. A missing tracking record means the project has no baseline yet.

The transition from queued to running freezes one `fix_verifications` record per open finding, keyed by run and finding. It stores the project, finding version, last sighting’s run ID and a digest of the finding state. A retry uses the original records. A record without a result means the scan has not published a recheck. Failed or interrupted runs cannot change findings through these records.

Publication records `still_present` with the current observation and evidence IDs only for an unambiguous repeat with comparable repository roles, branches, filters and supporting reads. Fresh observations still count as sightings independently of whether the old scope was comparable.

After independent discovery, the worker can [recheck a change](06-agent-led-security-review.md#how-the-agent-verifies-a-fix) in a primary file against a prior concern. It reserves a single `recheck` attempt in `hosted_runs` before dispatch. A replacement worker never resends a reserved request. The worker checkpoints only validated confirmations with the input and plan digests, separately from the report. A lost response leaves the check inconclusive.

Publication checks the frozen version, last sighting, both plans and current evidence again. An accepted `fix_confirmed` records the reason, explanation and current evidence IDs. It adds a resolution event without moving the last sighting. Other unmatched targets record `inconclusive` with a blocker, including stale versions, missing plans and superseded scans.

Publication commits the report, run, recheck results, tracking record, changed `findings` and new `finding_events` in one transaction. Order updates by request time and then run ID, as in run history. A late older request still publishes its report but cannot replace a later decision. Every advancing publication writes the tracking record, even when no finding changes, so concurrent writers must reconcile against the winning state.

Each finding stores its version, matching evidence, first and last sightings and any active resolution. Each event is unique by finding and run, and by finding and version. A sighting after resolution reopens the same finding without erasing the earlier resolution event. The run and evidence IDs point back to the sealed register for commits and excerpts. No model receives this history during publication.

### Collection ownership

The remaining collection and index tables describe the **proposed scheduling and triage schema**. The current manual queue uses one `manual_queue` slot per project and `manual_requests` for request receipts.

| Collection | Required invariant or query |
| :---- | :---- |
| `projects` | Store counters, deadline, active revision, pending run, `fullDue` and `nextScheduledFull`. Keep configuration and schedule revisions in `project_revisions`. |
| `threat_models` | Unique project and revision. Preserve immutable Markdown and a revision with null content when retired. |
| `runs` | Unique project sequence and scheduled slot. Keep state, execution generation, scope, plan revision and references to inputs, [budget](11-decisions-and-delivery-plan.md#g12-scheduling-on-a-single-host) and generated documents. Index unfinished runs in order. |
| `project_reviews` | One immutable report per reviewed run. Reference growing sections and lists by run and document key. Pin the assessment and decision versions used for the summary. |
| `observations`**,** `identities` | Link accepted sightings to a project identity. Deduplicate by run, unit and slot. Allow at most one [review item](#one-identity-across-repeated-observations) per identity. |
| `findings`**,** `assessments` | Store [claims and evidence](02-projects-evidence-and-findings.md#code-evidence-for-every-claim) on immutable assessments. Index findings by project, status, severity rank, descending first-seen time and ID. |
| `finding_events` | Unique finding and version. Store changes, source, request ID and timestamp. Read newest first. |
| `request_keys` | Store a fingerprint and response per key. Enforce the 24-hour limit even if [TTL cleanup](https://www.mongodb.com/docs/manual/core/index-ttl/) is delayed. Keep history separately. |

### Concurrent runs and repeated deliveries

A [partial unique index](https://www.mongodb.com/docs/manual/core/index-partial/) on `runs.projectId` for `state = running` limits each project to one active run. In the claim transaction, check the lowest unfinished sequence and conditionally claim only that run. Duplicate commands replay their result without allocating another sequence.

Keep `review_units` unique by run and unit. Retain results, gaps, records, project reviews and [fix verifications](06-agent-led-security-review.md#how-the-agent-verifies-a-fix) for the [project lifetime](11-decisions-and-delivery-plan.md#g11-review-history-and-backups). See the [index plan](#mongodb-keys-and-query-paths).

Use [MongoDB validation](https://www.mongodb.com/docs/manual/core/schema-validation/specify-json-schema/) for stored invariants. Keep external I/O outside transactions. Map BSON dates to UTC strings.

## MongoDB keys and query paths

Embed bounded settings, counts and claims with their owner. Reference growing inventories, units, assessments and histories by ID. Use global IDs for resources addressed without a project in the URL. Reject links across projects. Keys ascend unless marked descending.

### Keys that protect writes

| Collection group | Unique keys and conditions |
| :---- | :---- |
| **Project history** | `project_revisions` by projectId, version. `threat_models` by projectId, revision. Several project versions can share one schedule revision. |
| `runs` | Unique projectId, sequence. For scheduled work only, also projectId, scheduleRevision, scheduledFor. Use the latest covered slot. A partial unique key on projectId applies only while running. |
| **Inventory and units** | `inventory_files` by inventoryId, repositoryId, path. `review_units` by runId, unitId. For `review_records` and `observations` add the stable output slot. One unit may yield many proposals. |
| **Report contents** | `report_sections` by runId, documentKey, sectionId. `report_entries` by runId, kind, entryId. |
| **Review and findings** | `review_items` and `findings` each enforce one row per projectId, identityId. A review event uses itemId, version. A finding event uses findingId, event.version. |
| **Results** | `fix_verifications` by projectId, findingId, runId. `project_reviews` by runId. `request_keys` by key, with an independent expiry index on expiresAt. |

### Indexes that serve reads

**Work queue.** Find the lowest unfinished sequence by project. Only that run may start, even when other workers are free.

**Findings.** Order by projectId, status, severityRank, firstSeenAt descending and ID ascending. Preserve the full sort key in each cursor. Check the all-status query separately.

**Pending items.** Index by projectId, state, firstSeenAt descending and ID ascending. Resolve run-filtered revisits through observations keyed by projectId, runId and identityId.

**Before release** · Verify plans at realistic history sizes. Test duplicates and races on a replica set.

## What must survive a restart?

Return `202 Accepted` only after the service can recover the requested operation from MongoDB. The API resolves repository revisions before acceptance. See the [manual submission path](03-architecture-and-standalone-review.md#trace-a-manual-command) for current behaviour. The following boundaries include planned scheduling and human decisions.

### Transaction boundaries

| Operation | Commit together |
| :---- | :---- |
| **Create or edit a project** | Save the immutable configuration, current pointer and replay result. Only scheduling or scope changes replace an existing schedule revision and deadline. Keep earlier revisions. |
| **Accept a scan** | Freeze commits, filters, project revision, any saved threat model, review version, provider and model. Commit the sequence, queued run and either the scheduled deadline advance or the manual replay response together. [Start the Workflow after commit](05-scheduling-and-recovery.md#from-a-deadline-to-a-scan). Replays return the same ID. |
| **Change a finding** | Match the version. For a fix, recheck the verified run and finding together. Commit the decision, event, finding and replay response atomically. |
| **Promote or dismiss** | Check the pending version. Save the decision, event and replay result. Promotion also creates and links a rated finding in the same transaction. |
| **Publish a threat model** | Save the revision, update the project pointer and version, and queue reassessment. The next scan revisits affected work. |
| **Finish a scan** | Verify execution generation and plan revision. Commit final [coverage](06-agent-led-security-review.md#how-the-backend-determines-completion), terminal state, report manifest and queue changes together. Clear only the matching scheduled ID. |

### Resume from the last durable step

Record the open finding versions at the start of execution. On retry restore these inputs and the plan pinned at acceptance. If a required version is unavailable, record a gap. Never silently use a newer version.

**Apply results once.** Persist the [unit result](#work-units-coverage-and-resource-use) and any new required checks together. Keep unit IDs stable across retries. A crashed attempt cannot erase an obligation or count the same answer twice. Only the active execution generation can finalize the run.

**Recovery test** · Queue a manual scan with the worker stopped. Restart both processes, replay the request, then interrupt the worker after an accepted read. Advance the fixture branch. Verify one run, the original commit and a single observation after recovery.

## Schema ownership and migrations

**Fresh state only.** This version requires a new MongoDB database and fresh Temporal state. There is no migration for previous project records, review plans, reports, checkpoints or Workflow histories. Keep any previous installation’s backups separate. Recovery and repeat publication apply only to current-format runs.

The [Pydantic types](../backend/codesec/domain.py), [review contract](../backend/codesec/review_contract.py), [report records](../backend/codesec/report.py) and [FastAPI routes](../backend/codesec/api.py) define the implemented shapes. Validate the storage version on read. Keep it separate from a project revision, finding version, review version or API version. Never invent missing identity or evidence fields.

**Limit** · A schema checks structure. The application verifies relationships, source reads, coverage arithmetic and legal state changes. Database indexes protect concurrent writes.

## Two outcomes from one partial review

The Orders example separates changes to a finding from changes to the review queue. Both start from the same run. The test cases below describe alternative human decisions where indicated.

### R-92 finishes on 19 December

| Record | Durable outcome |
| :---- | :---- |
| **Run R-92** | Project version 5 and threat revision 4. Two component reviews finish. U-3 cannot refresh supporting code. U-4 supplies the independent check. Coverage is 3/4. R-91 remains the last comparable full scan. |
| **Finding F-104** | Assessment A-04 cites current E1 and retains historical E2. The recheck is inconclusive. Version 7 remains Open, High, reviewed and stale. EV-104-7 records the change. |
| **Observation O-27** | A separate export case cites E5 through C5 in A-05. The check supports the fact. Impact is uncertain, so the proposed severity is null. One pending review item enters the queue at version 1. |

### O-27 becomes F-105

A reviewer chooses Medium and supplies a note. The backend compares item version 1, links the identity to F-105 and records both histories atomically. F-105 starts Open and reviewed at version 1. The proposal in A-05 remains unrated. R-92 still reports one new observation and zero new findings.

### F-104 has two alternative timelines

| Case path | Version 8 | Version 9 |
| :---- | :---- | :---- |
| **Confirm a repair** | [R-94](09-web-interface-and-api.md#confirming-a-verified-fix) rechecks E6 and E7 in a later comparable full scan. | Resolve F-104 automatically and link the resolution to R-94. Keep the last sighting unchanged. |
| **Accept risk** | A human accepts the risk and sets 15 January 2027 as the review date. The finding becomes Resolved. | A later explicit reopen clears the active resolution. Preserve the exception in history. |

**Regression test** · Run each timeline from its own copy of version 7. An identical request replay adds no event. A conflicting edit against an older version returns 409. O-28 belongs to a separate project with independent verification off.

[Previous 03](03-architecture-and-standalone-review.md) / [Design index](README.md) / [Next 05](05-scheduling-and-recovery.md)
