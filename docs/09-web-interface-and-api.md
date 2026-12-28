# 09 — Web interface and API

[Design index](README.md) / Code Security v1.20

The [MVP](../TECHNOLOGY.md#local-application) opens each review at its executive summary. FastAPI serves progress, coverage, evidence and [published documents](04-data-model.md#publishing-a-review) from MongoDB. No Temporal connection or report directory is needed to read them. The inbox and write operations below belong to full v1.

## Choose a model for CWE classification

The [CWE classification setting](guide.md#choose-a-cwe-classifier) applies to future manual reviews across projects. **Use review model** is the default and reset option. A dedicated model changes only the mapper, including its optional second call. It never changes the review model or reclassifies a saved report.

Use the existing catalog picker in **Global settings → Models**. Show the provider, endpoint and exact model ID. Save against the displayed preference and provider revisions. If another editor changes either, reload before saving. Saving a preference starts no review and cannot authorize a new credential destination.

### Use configured providers

**New run** shows the project source, Conversational V3 and the selected review model. Keep provider and model overrides under **Advanced**, collapsed by default. **Queue run** starts the review without a separate confirmation. If the saved classifier is unavailable or stale, block submission and direct the operator to Models. Never silently substitute the review model.

Selecting a dedicated classifier authorizes its provider to receive observations and cited evidence on future runs, including local reviews. Each distinct observation adds up to two calls, including the optional refinement. The classifier receives the observation, cited excerpts and source locations, local candidate definitions and any refinement query. It does not receive the review conversation or threat document. Observation text can still reveal project context.

To keep both stages local, select a local review model and **Use review model** in Models. Sharing a private threat document with the reviewer remains a separate opt-in for each run.

### Keep accepted runs reproducible

Recheck both catalog selections and the preference revision when accepting the run. Include both targets and the private sharing choice in the request identity. A retry of the accepted request returns the same run. Changed inputs require a new request. Freeze the provider, endpoint, protocol, model ID, revisions and rates for each stage. Never store credential values in the plan.

On resume, use the frozen selections, subject to the worker's current destination and credential checks. Keep historical plans without a separate selection on their original model. If the classifier becomes unavailable after acceptance, retain the review and mark the affected mappings unavailable. Never redirect a request to another model.

Attribute requests, tokens and estimated costs to the model that handled each attempt. Keep each estimate with its rate revision. Capped plans reject dedicated models because their budget covers only one price schedule. Use the [classification pilot](10-operations-and-evaluation.md#how-often-does-the-mapper-choose-the-right-cwe) to compare candidates separately from review quality.

## Findings inbox

Start on Open findings. Use the [HTTP client](03-architecture-and-standalone-review.md#the-frontend-uses-only-http) for all four views. The project selector applies to Findings, [Needs Review](#needs-review) and Runs. Show the unfiltered pending count on the badge.

**Screen example** · Orders shows four open findings. F-104 is High and marked stale. The coverage warning links to R-92. Selecting the row opens the finding detail.

### Find an issue and return to the same row

Search ID, title, file path or CWE. Combine status, repository and severity. A repository match includes secondary evidence, so selecting platform still returns F-104. Order by effective severity, first seen descending and ID ascending.

Keep filters, project and cursor in the page URL. For `/projects/orders/findings?status=Open&severity=High` the client requests the same path under `/v1`. Back restores focus. Offer Next when a cursor is present.

**Different empty states** · With no projects, show [how to create one](#configure-a-project). Before the first scan, display “Awaiting first scan.” Offer Clear filters for no matches. Keep the current query and offer Retry on failure.

## Finding detail

Open `/findings/F-104` to see the current decision, evidence, history and latest recheck. R-92 could not verify the fix. The reviewer can still record another resolution reason.

**Screen example** · F-104 · Open · High · Medium confidence · threat revision 4. C1 links to E1 for the current local write. E2 is historical. Support access and delivery remain conditional. The supporting source could not be refreshed. R-92 is inconclusive and Fixed is disabled.

### What the actions mean

Show source links per claim. C1 opens E1. Label E2 historical. Offer [fixed confirmation](#confirming-a-verified-fix) only for an Open, non-stale finding with a `fix_confirmed` result. The API rechecks eligibility. Severity changes use the API.

Copy fix brief returns the finding ID, affected commits, goal, tests and stale-evidence warning. Offer selectable text if the clipboard fails. A developer can use the brief with a coding tool. The service has no patch or push action.

## Runs and coverage

In `/projects/orders/runs?run=R-92`, `run` selects a row. Fetch `GET /v1/runs/R-92` for [coverage and gaps](#reading-coverage-from-the-api). R-92 added one [queue item](#needs-review) and no findings.

**Screen example** · R-92 · Complete · 3 of 4 units finished. Components 2/2, rechecks 0/1 and independent checks 1/1. U-3 needs demo/platform for F-104. Zero new findings and one new observation. R-91 remains the full-coverage baseline. R-90 was skipped.

| State | What the browser shows |
| :---- | :---- |
| **Queued or running** | Poll every five seconds while visible. Back off on errors. Show a dash before planning. Counts may grow while the scan runs. |
| **Complete** | Show final counts, scope and the reason for each gap. Only a comparable full scan without gaps advances the baseline. Reassessments have no coverage. |
| **Failed** | Show the failure reason and saved work. Distinguish unknown coverage from zero completed units. |
| **Skipped** | Explain why no review was due. Keep the previous baseline. |

Stop polling on a terminal result. The observation link filters the current queue by run. A later human decision leaves R-92 at three of four units.

### Reading a review

In the [read-only MVP](../TECHNOLOGY.md#local-application), open a run at its executive summary. Keep scope, incomplete work and validation warnings visible while navigating the [review documents](12-standard-review-documents.md). Let a maintainer follow an action to its group, individual observation, chapter and source. Show informational improvements separately from concerns awaiting a severity.

The full v1 hosted browser uses only [the 19 API operations](11-decisions-and-delivery-plan.md#g16-the-v1-api-contract). Its Runs view shows the existing coverage and result counts. Keep the full documents in local project history and render them on the trusted host. Do not serve the results directory as static frontend files.

## Resolve and reopen

On the finding detail page, show one inline form at a time beside the evidence. Require a note to resolve or reopen. Preserve the original resolution in history. Unrated observations have [their own actions](#needs-review).

**Screen example** · Resolve F-104 as accepted risk with a temporary exception note and review date 15 January 2027. Show Reopen after success. A version conflict preserves the draft.

### Ask for the relevant evidence

| Reason | Additional requirements |
| :---- | :---- |
| `fixed` | Require a current `fix_confirmed` result from a later comparable full scan. Show its evidence. A reviewer [confirms with a note](#confirming-a-verified-fix) and `verifiedRunId`. A PR link is optional. |
| `accepted_risk` | Supply a future UTC date in `reviewOn`. In the detail view, show a reminder when `resolution.reason` is `accepted_risk` and the date is today or earlier in UTC. Keep the finding Resolved. |
| `duplicate` | Supply `duplicateOf` pointing to a different finding in the same project. |
| `false_positive` **or** `other` | A nonblank note suffices. Omit fields that belong to a different reason. |

### Preserve the draft

Keep the draft during a conflict. Refresh and require fresh confirmation. A changed request uses a new key. Here a human accepts risk at version 7 and creates version 8. The [fixed example](#confirming-a-verified-fix) shows a separate timeline in which no risk was accepted.

## Needs Review

Open `/projects/orders/observations` to see supported cases awaiting a rating. Expand a row in place. Show the usual assessment, current citations and the two questions the reviewer needs to answer.

**Screen example** · Orders · one pending item. O-27, Customer email in the export audit log. R-92, 19 Dec, threat model revision 4. High confidence, unrated. E5 confirms the write at internal/exports/audit.go lines 18-22. Verify log access and retention. The example selects Medium and supplies a note. Promote, dismiss or defer.

### Three choices for the reviewer

**Promote** with a severity and note. Open the resulting finding. **Dismiss** with a reason to remove the item and preserve its history. **Defer** closes the form without a write. The next scan reconsiders the pending case.

When `stale` is true, disable promotion and request another review. If the API identifies the affected source, name it. Preserve an unsaved note on conflict. Refresh the [pending list](#review-queue-api) before retrying.

## Configure a project

Base URL · `http://127.0.0.1:8080/v1`. Send JSON and an `Idempotency-Key` on writes. In the tables, `{p}`, `{r}`, `{f}` and `{o}` stand for project, run, finding and observation IDs.

| Method | Path under `/v1` | Purpose | HTTP |
| :---- | :---- | :---- | :---- |
| **GET** | `/projects` | List projects by name and ID | 200 |
| **POST** | `/projects` | Create a project | 201 |
| **GET** | `/projects/{p}` | Read configuration and scan coverage | 200 |
| **PATCH** | `/projects/{p}` | Edit scope, name, schedule or verification | 200 |
| **GET** | `/projects/{p}/threat-models` | Read document revisions, newest first | 200 |
| **POST** | `/projects/{p}/threat-models` | Activate a revision and queue reassessment | 201 |

### Create Orders with public repositories

Orders sets no file filters and opts into [independent verification](11-decisions-and-delivery-plan.md#g14-optional-independent-verification). To narrow either entry, set its [include and exclude patterns](11-decisions-and-delivery-plan.md#g15-file-selection-and-review-order) when creating the project.

```json
{
  "id": "orders", "name": "Orders",
  "independentVerification": {"enabled": true, "profile": "local-checker"},
  "repositories": [
    {"repository": "demo/orders-api", "branch": "main", "mode": "scan"},
    {"repository": "demo/platform", "branch": "main", "mode": "context"}
  ],
  "schedule": {
    "dailyAt": "03:00", "timeZone": "UTC", "fullDay": "Sun", "paused": false
  }
}
```

### Change settings or the threat model

PATCH requires `expectedVersion`. Omit `repositories` to keep existing filters. Supply the full list to replace it. Invalid patterns return 422. A temporary repository lookup failure returns 503.

Use `/projects/orders/threat-models` to add a local revision. The next scan uses it even when code is unchanged. Set `markdown` to null to retire it.

```json
{
  "expectedVersion": 4,
  "markdown": "Production uses real orders. Support can read shared logs."
}
```

## Request a scan and query results

Use the run ID to resume after a timeout. The project shows the last complete scan and next deadline. Run detail shows pinned revisions and commits, repository outcomes, coverage and sanitized errors.

| Method | Path under `/v1` | Purpose | HTTP |
| :---- | :---- | :---- | :---- |
| **GET** | `/projects/{p}/runs` | List runs, newest request first | 200 |
| **POST** | `/projects/{p}/runs` | Queue a full scan | 202 |
| **GET** | `/runs/{r}` | Inspect scope, coverage and gaps | 200 |
| **GET** | `/projects/{p}/findings` | Filter and page through findings | 200 |

### Local scan queue

The development reader’s `/queue` page lists active scans, separate from the observation queue in Needs Review. `GET /v1/queue` returns visible runs oldest first, with the project slug, run ID, frozen engine and model, request time, state, `cancellable` and `cancelling`.

For one or more manual scans, send a same-origin `POST /v1/queue/cancel` with `{"runs":[{"project":"orders","runId":"R-93"}]}`. Use the full IDs from the confirmation, never a wildcard. Each distinct target returns its own outcome: `cancelled`, `cancelling`, `finished` or `unconfirmed`. Retry uncertain requests with the same targets. An unconfirmed result does not disclose whether a hidden run exists.

### Request one full check

```http
POST /v1/projects/orders/runs
Content-Type: application/json
Idempotency-Key: orders-check-93

{"scope": "full"}
```

Expect 202 with a run summary and a `Location` such as `/v1/runs/R-93`. Poll that URL while queued or running. On an uncertain submission, resend the original body and key. A second intended run needs a new key. The scheduler alone chooses changed scope.

| Query | Behaviour |
| :---- | :---- |
| **Findings** | Combine `status`, `severity`, `repository`, `q`, `reviewState` and `stale`. Default to Open. Set `status=all` to include resolved findings. |
| **Lists** | Return `items`, `total` and `nextCursor`. Use 25 items by default, up to 100. Repeat the same filters until the next cursor is null. |
| **Runs and history** | Sort runs by newest request. Show finding events and threat revisions newest first. List projects by name and ID. |

### Interpret the run

Run detail shows frozen `independentVerification`, pinned commits, `threatModelRevision` and [coverage](#reading-coverage-from-the-api). Incomplete coverage cannot verify a fix. Administrative reassessments leave the full baseline unchanged.

## Reading coverage from the API

Read `GET /v1/runs/R-92` to explain the [coverage gap](#runs-and-coverage). Orders explicitly enabled the checker. The `coverage` object below counts one independent check.

```json
{
  "components": {"completed": 2, "required": 2},
  "rechecks": {"completed": 0, "required": 1},
  "independentChecks": {"completed": 1, "required": 1},
  "total": {"completed": 3, "required": 4},
  "gaps": [
    {
      "unitId": "U-3",
      "kind": "recheck",
      "reason": "F-104 requires demo/platform, which was unavailable."
    }
  ]
}
```

### Reconcile the four units

| Unit | Backend record for R-92 |
| :---- | :---- |
| **U-1 and U-2** | Two component reviews finished. One confirmed the local write. The other identified the email in the export audit log. |
| **U-3** | Current supporting code for F-104 was unavailable. Record one gap on the recheck. The [inventory check](11-decisions-and-delivery-plan.md#g13-source-inventory-and-map-quality) adds no separate unit for the same missing input. |
| **U-4** | Orders enabled verification. The check of O-27 finished. A human rating is still pending in [Needs Review](#needs-review). |

### Check the numbers against the saved plan

With verification off, keep `independentChecks` at 0/0. Coverage is null before planning, on planning failure, for skipped runs and for reassessments. Sum all three unit types. List one gap per unfinished unit at finalization.

**Retry test** · Given 24 of 24 component reviews, 11 of 12 rechecks and 6 of 6 independent checks, the total is 41 of 42. Replaying a completed unit leaves it at 41. Finishing the missing recheck before finalization brings it to 42. If retries run out first, keep the gap visible at 41 of 42 even if the review publishes successfully.

## Record a review decision

Read `version` from the latest finding and send it as `expectedVersion` on each edit. The service returns the updated finding so the client can refresh severity and status and derive which controls to show.

| Method | Path under `/v1` | Purpose | HTTP |
| :---- | :---- | :---- | :---- |
| **GET** | `/findings/{f}` | Read assessment and latest verification | 200 |
| **PATCH** | `/findings/{f}` | Record a severity decision | 200 |
| **GET** | `/findings/{f}/events` | Read the newest changes first | 200 |
| **GET** | `/findings/{f}/fix-brief` | Read a plain-text brief in a JSON envelope | 200 |
| **POST** | `/findings/{f}/resolve` | Record a human resolution decision | 200 |
| **POST** | `/findings/{f}/reopen` | Reopen a resolved finding with a note | 200 |

### One decision at version 7

Use `POST /v1/findings/F-104/resolve` with a fresh key and the body below. Repeating the exact command within 24 hours replays the response before checking the now-stale version.

```json
{
  "expectedVersion": 7, "reason": "accepted_risk",
  "reviewOn": "2027-01-15",
  "note": "Temporary exception pending log migration."
}
```

A severity PATCH requires `assessmentId`, `severity`, `expectedVersion` and `note`. Only one action at version 7 can commit. To resolve as fixed, use the [verified run and human confirmation](#confirming-a-verified-fix). Reopen with the latest version and a new note.

### Recover from failure

| HTTP | Client response |
| :---- | :---- |
| **409** | Reload a stale version or superseded check. Keep the draft. For `in_progress`, retry the same payload and key. |
| **422** | Correct invalid input. If verification is missing or ineligible, leave the finding open. An edited command needs a new key. |
| **503** | Keep the draft and retry with identical input. Do not imply that the change succeeded. |

Use `application/problem+json` with stable code and request ID. Include the current version on a stale edit and a field name when relevant.

## Confirming a verified fix

In this alternative to [accepting risk](#resolve-and-reopen), F-104 stays Open after R-92. Later, full scan R-94 rechecks the repair and supporting code. The new verification advances the finding to version 8. A reviewer reads the evidence before choosing **Confirm fix**.

**Screen example** · F-104 is Open at version 8. Run R-94 confirms a fix. E6 at orders-api b6c82df shows only the order ID and outcome. E7 at platform 60a2b5e confirms the access rule was reread. Review both citations and submit a note to confirm. Cancel leaves the finding Open.

### Record the decision

Read `GET /v1/findings/F-104`. A null `verification` means no explicit recheck is available. For a current `fix_confirmed` result, send the following body to `POST /v1/findings/F-104/resolve` with an `Idempotency-Key`.

```json
{
  "expectedVersion": 8,
  "reason": "fixed",
  "verifiedRunId": "R-94",
  "note": "Verified that the order log no longer records customer notes."
}
```

In one transaction, check the version, latest result, project, finding, scan eligibility and freshness. Reject superseded decisions with 409 and missing or ineligible proof with 422. On success, record version 9, the run, note, time and one resolution event. A retry with the same key replays that decision.

**Trusted installation** · The UI requires deliberate confirmation. The agent and scheduler have no resolution action. The API records a request and a note. Without authentication it cannot verify who sent the request or distinguish a person from a script.

## Review queue API

The list returns pending observations with the full assessment, evidence and missing context. `{o}` is an observation ID. Both writes require an `Idempotency-Key` and the version displayed to the reviewer.

| Method | Path under `/v1` | Purpose | HTTP |
| :---- | :---- | :---- | :---- |
| **GET** | `/projects/{p}/observations` | List pending observations | 200 |
| **POST** | `/observations/{o}/promote` | Create and return an Open finding | 201 |
| **POST** | `/observations/{o}/dismiss` | Record a reason and remove from view | 204 |

### Read the queue

`GET /v1/projects/orders/observations?runId=R-92` matches pending cases linked to R-92. Each item’s `runId` identifies its first run. Sort by first seen descending, then ID ascending. Page with `nextCursor`. The unfiltered `total` supplies the badge. R-92 retains `newObservations` of one after O-27 leaves the queue.

### Promote O-27

Send this body to `POST /v1/observations/O-27/promote` after confirming who can read the audit log and how long entries are retained.

```json
{
  "expectedVersion": 1,
  "severity": "Medium",
  "note": "Only the export team has access. Entries expire after seven days."
}
```

Return F-105 as Open and reviewed, with `Location: /v1/findings/F-105`. Preserve the original dates, assessment, evidence and link to the observation. Record the human note separately.

### Dismiss O-27 in an alternative scenario

If a reviewer verifies that the environment uses synthetic addresses, send this body to `POST /v1/observations/O-27/dismiss`. Return an empty response and retain the decision. Deferring requires no endpoint.

```json
{
  "expectedVersion": 1,
  "note": "Only synthetic addresses are recorded in this environment."
}
```

**Race and replay** · Only one action at version 1 can succeed. Replay the original success for the same key and payload. Return 409 on a stale version, an already decided item or promotion with stale evidence.

[Previous 08](08-changed-runs-and-reuse.md) / [Design index](README.md) / [Next 10](10-operations-and-evaluation.md)
