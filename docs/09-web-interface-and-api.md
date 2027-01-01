# 09 — Web interface and API

[Design index](README.md) / Code Security v1.20

Under the [MVP objective](../OBJECTIVE.md), open each project on its observations and each historical review at its executive summary. Show open findings first and resolved findings below them, even when none remain open. Count only open findings by severity. Link each sighting and resolution to its date, scan and evidence.

FastAPI serves progress, coverage, evidence and [published documents](04-data-model.md#publishing-a-review) from MongoDB. No Temporal connection or report directory is needed to read them. The [provider controls](#use-configured-providers), [scan queue](#local-scan-queue) and [manual request](#request-one-full-check) describe the current application. The Orders screens, human triage actions, scheduled reviews and unit counts illustrate the proposed full v1 contract.

## Use configured providers

**New run** shows the project source and selected review model. Open **Advanced** to change the provider or model for this run. **Queue run** submits a full review and freezes the provider, exact model and any [saved threat document](07-public-repositories-and-local-review-data.md#inputs-for-the-primary-reviewer). The selected model automatically receives the document if discovery produces observations.

**Global settings → CWE MCP** reads the [worker configuration](guide.md#configure-cwe-mcp) from `GET /v1/cwe/configuration`. The response contains an endpoint or a configuration problem, never the bearer token. It does not test connectivity. Leave the review model picker independent of this setting.

At submission, the API reads the worker configuration and freezes `cweMcpEndpoint` in the plan. The browser does not supply a destination. With no valid configuration, skip mapping. Otherwise send each distinct observation and its cited public evidence to the configured service. Exclude the private threat document and review conversation. The deployment may use another provider and incur charges.

Retries keep the original plan. Check the frozen destination against the current worker configuration before dispatch. Never redirect an accepted run or add mapping to a plan without it. A deployment change or service failure leaves the affected mapping unavailable without blocking publication. Record attempts separately and leave unknown MCP usage and cost out of review model estimates.

## Findings inbox

In the planned four-view interface, start on Open findings. Use the [HTTP client](03-architecture-and-standalone-review.md#the-frontend-uses-only-http) for all four views. The project selector applies to Findings, [Needs Review](#needs-review) and Runs. Show the unfiltered pending count on the badge.

**Screen example** · Orders shows four open findings. F-104 is High and marked stale. The coverage warning links to R-92. Selecting the row opens the finding detail.

### Find an issue and return to the same row

Search ID, title, file path or CWE. Combine status, repository and severity. A repository match includes secondary evidence, so selecting platform still returns F-104. Order by effective severity, first seen descending and ID ascending.

Keep filters, project and cursor in the page URL. For `/projects/orders/findings?status=Open&severity=High` the client requests the same path under `/v1`. Back restores focus. Offer Next when a cursor is present.

**Different empty states** · With no projects, show [how to create one](#configure-a-project). Before the first scan, display “Awaiting first scan.” Offer Clear filters for no matches. Keep the current query and offer Retry on failure.

## Finding detail

Open `/findings/F-104` to see the current decision, evidence, history and latest recheck. R-92 could not verify the fix. The reviewer can still record another resolution reason.

**Screen example** · F-104 · Open · High · Medium confidence · threat revision 4. C1 links to E1 for the current local write. E2 is historical. Support access and delivery remain conditional. The supporting source could not be refreshed. R-92 is inconclusive, so F-104 stays open.

### What the actions mean

Show source links per claim. C1 opens E1. Label E2 historical. Show the [verified fix](#confirming-a-verified-fix) with its evidence when a recheck resolves a finding. Severity changes use the API.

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

Open a published run at its executive summary. Follow a recommendation to the individual observation, group, chapter and source. **Progress** shows the scope and incomplete work. V5 rates every observation Informational, Low, Medium, High or Critical. Informational items count as rated observations, not pending decisions.

**DEBUG** shows attempt metadata, saved [review documents](12-standard-review-documents.md) and a [summary of Temporal history](../backend/codesec/temporal_debug.py). It does not capture raw model prompts or responses. Only the history view requires a live Temporal connection.

## Resolve and reopen

For manual decisions in full v1, show one inline form at a time beside the evidence. Require a note to resolve or reopen manually. Preserve the original resolution in history. Unrated observations have [their own actions](#needs-review).

**Screen example** · Resolve F-104 as accepted risk with a temporary exception note and review date 15 January 2027. Show Reopen after success. A version conflict preserves the draft.

### Ask for the relevant evidence

| Reason | Additional requirements |
| :---- | :---- |
| `fixed` or `no-longer-present` | The service records these automatically after a verified recheck. Neither is a manual choice. |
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

The application manages current project settings through `/v1/project-settings` and lists projects at `/v1/projects`. The following tables and Orders examples describe the [proposed 19 operations](11-decisions-and-delivery-plan.md#g16-the-v1-api-contract), not the current [FastAPI routes](../backend/codesec/api.py). In the tables, `{p}`, `{r}`, `{f}` and `{o}` stand for project, run, finding and observation IDs.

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

Use the run ID to resume polling after a timeout. The proposed API adds a comparable baseline, a next deadline and triage filters to the review history.

| Method | Path under `/v1` | Purpose | HTTP |
| :---- | :---- | :---- | :---- |
| **GET** | `/projects/{p}/runs` | List runs, newest request first | 200 |
| **POST** | `/projects/{p}/runs` | Queue a full scan | 202 |
| **GET** | `/runs/{r}` | Inspect scope, coverage and gaps | 200 |
| **GET** | `/projects/{p}/findings` | Filter and page through findings | 200 |

### Local scan queue

The application’s `/queue` page lists active scans, separate from the proposed observation queue in Needs Review. `GET /v1/queue` returns visible runs oldest first, with the project slug, run ID, frozen provider and model, request time, state, `cancellable` and `cancelling`.

For one or more manual scans, send a same-origin `POST /v1/queue/cancel` with `{"runs":[{"project":"orders","runId":"R-93"}]}`. Use the full IDs from the confirmation, never a wildcard. Each distinct target returns its own outcome: `cancelled`, `cancelling`, `finished` or `unconfirmed`. Retry uncertain requests with the same targets. An unconfirmed result does not disclose whether a hidden run exists.

### Request one full check

The browser sends a same-origin request with `manual.projectRevision` and `manual.confirmedScope` from `GET /v1/projects`, the selected provider ID, its quoted revision in `If-Match`, the exact model ID and a fresh UUID key. The server resolves the threat model from that project revision. The example assumes revision 5.

```http
POST /v1/projects/orders/runs
Origin: <application origin>
Content-Type: application/json
Idempotency-Key: d61d23d2-debe-4a31-bc96-189a6cf47b48
If-Match: "<provider revision>"

{
  "scope": "full",
  "providerId": "<provider ID>", "model": "<model ID>",
  "projectRevision": 5, "confirmedScope": "<confirmed scope>"
}
```

The API rejects extra fields, including `engine` and `reviewVersion`, with HTTP 422 before preparing source or queueing a run. The [review version](03-architecture-and-standalone-review.md#the-review-engine-contract) stays internal.

Expect 202 with a scan and a `Location` such as `/v1/runs/R-93`. Poll that URL while queued or running. On an uncertain submission, resend the original body, headers and key. Matching submissions share the outstanding run. A conflicting choice cannot replace it. Reload stale settings before submitting again.

| Query | Planned behaviour |
| :---- | :---- |
| **Findings** | Combine `status`, `severity`, `repository`, `q`, `reviewState` and `stale`. Default to Open. Set `status=all` to include resolved findings. |
| **Lists** | Return `items`, `total` and `nextCursor`. Use 25 items by default, up to 100. Repeat the same filters until the next cursor is null. |
| **Runs and history** | Sort runs by newest request. Show finding events and threat revisions newest first. List projects by name and ID. |

### Interpret the run

Run detail shows the accepted project scope, provider, model, pinned commits or repository problems and available progress. The full design would add `independentVerification`, `threatModelRevision` and [unit coverage](#reading-coverage-from-the-api). Administrative reassessments would leave the full baseline unchanged.

## Reading coverage from the API

In the proposed `GET /v1/runs/R-92` response, Orders explicitly enabled the checker. The `coverage` object below counts one independent check and explains the [coverage gap](#runs-and-coverage).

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

A severity PATCH requires `assessmentId`, `severity`, `expectedVersion` and `note`. Only one action at version 7 can commit. A [verified repair](#confirming-a-verified-fix) needs no manual request.

### Recover from failure

| HTTP | Client response |
| :---- | :---- |
| **409** | Reload a stale version or superseded check. Keep the draft. For `in_progress`, retry the same payload and key. |
| **422** | Correct invalid input. If verification is missing or ineligible, leave the finding open. An edited command needs a new key. |
| **503** | Keep the draft and retry with identical input. Do not imply that the change succeeded. |

Use `application/problem+json` with stable code and request ID. Include the current version on a stale edit and a field name when relevant.

## Confirming a verified fix

In this alternative to [accepting risk](#resolve-and-reopen), F-104 stays Open after the inconclusive R-92. Later, full scan R-94 rechecks the repair and supporting code. E6 at orders-api b6c82df shows only the order ID and outcome. E7 at platform 60a2b5e confirms the access rule was reread.

At publication the service checks ownership, version, eligibility and evidence before recording the verified result and automatically resolving F-104. A retry adds no second event. Show **Resolved · Fixed**, the resolution date and a link to R-94. Keep the previous last-seen date. If a later scan confirms recurrence, show F-104 as Open again and keep the R-94 resolution in history.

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
