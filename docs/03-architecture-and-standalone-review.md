# 03 — Architecture and review execution

[Design index](README.md) / Code Security v1.20

## Technology choices

The browser submits a full project review to FastAPI. A Python worker runs [Conversational V5](#the-review-engine-contract) through Temporal and saves results in MongoDB. A maintainer can close the browser during a scan and open the published report later without a running worker, Temporal or model.

**Installation boundary** · Start with fresh MongoDB and Temporal state. Do not attach a previous installation's data or resume its Workflows. This is separate from [recovering an interrupted review](05-scheduling-and-recovery.md#when-does-recovery-need-github) on the current installation.

### Decisions for v1

| Concern | Choice | Why it fits |
| :---- | :---- | :---- |
| **Runtime** | Python 3.15, [uv](https://docs.astral.sh/uv/concepts/projects/sync/) | A shared type system for HTTP, stored documents and model output. Commit the lockfile and build from it. |
| **Web and API** | HTML, CSS, JavaScript, FastAPI and Uvicorn | Serve static assets and the [JSON API](#the-frontend-uses-only-http) on one origin. |
| **Storage** | MongoDB, async PyMongo | A replica set supports atomic publication of the report, run outcome and finding changes. |
| **Execution** | Temporal, [Python SDK](https://github.com/temporalio/sdk-python) | Workflows coordinate stages. Activities perform I/O, run the agent and checkpoint progress. Calendar scheduling is [planned](05-scheduling-and-recovery.md#scheduling-by-local-time). |
| **Review engine** | Conversational V5, Pydantic AI | One [review contract](#the-review-engine-contract) for a single repository or several reviewed together. |
| **Delivery** | uv, pytest, Docker Compose | Run [local services](guide.md#local-development) and test the API and worker against the same replica set. |

### Define the domain once

Use [canonical Pydantic types](04-data-model.md#one-set-of-pydantic-domain-models) in the API, worker and storage adapters. Validate requests, evidence and model output before accepting them. A [synthetic fixture](#synthetic-fixtures) can exercise those checks but cannot establish review quality.

## Hosted component boundaries

The diagram shows the report read path and the worker's dependencies. Submission also requires the API to prepare the public source inventory and save the accepted run.

![The browser reads MongoDB reports through FastAPI. The worker polls Temporal, reads public GitHub, calls the configured model and stores results.](images/hosted-components.svg)

### Frontend and API

Uvicorn runs FastAPI. The API serves the [browser files](#the-frontend-uses-only-http) and `/v1` on the same origin. It manages projects, providers and models, accepts manual runs, and reads saved reports. Anyone who can reach this local service has full application permissions. Keep it on trusted loopback.

### Backend worker

The [manual worker](../examples/hosted.py) dispatches queued reviews and registers [Workflows and Activities](../backend/codesec/hosted_workflow.py). It handles provider access, validates the source against the accepted plan and saves progress, findings and reports. The API does not run inference.

### Review engine

The [V5 reader](../backend/codesec/reviewer_v5/agent.py) can request bounded reads and use private scratch space. It cannot publish findings or change the plan. The worker checks citations, validates each decision and [reconciles the report](12-standard-review-documents.md#how-to-check-a-report) before publication.

## Backend packages and transactions

### Backend packages and shared contracts

| Module in `backend/codesec/` | Responsibility |
| :---- | :---- |
| `api`, `manual` | Validate HTTP input, accept or cancel a run and return project and report views. |
| `project_plan`, `projects` | Freeze the project, repository pins, provider and model. Bind the worker job to that plan. |
| `domain`, `review_contract`, `review` | Define immutable requests, the review version, stage order, evidence and typed review results. |
| `snapshot`, `clone`, `inventory` | Check public identity and acquire filtered Git objects without checking out or executing files. |
| `hosted_workflow`, `hosted` | Coordinate stages and run model calls and tools inside Activities. Check approval, capacity, cancellation and attempt state. |
| `reviewer_v5`, `review_inputs` | Manage reader receipts, sealed evidence, paged assessment and subsequent decisions. |
| `report`, `publication`, `finding_store` | Validate documents and commit the report, rechecks and project history. |

### Trace a manual command

1. **Accept.** The browser sends `POST /v1/projects/orders/runs` with the project revision, scope, selected provider and model, `If-Match` for the provider revision and a UUID `Idempotency-Key`.
2. **Prepare.** Resolve each configured branch and verify public identity. Pin the commit, tree and filtered inventory or record a repository problem. Require at least one readable primary. Freeze the review provider, HTTPS endpoint, protocol, exact model ID, reasoning setting, optional CWE MCP endpoint and any [saved threat model](07-public-repositories-and-local-review-data.md#inputs-for-the-primary-reviewer). Keep credential values out of the plan.
3. **Commit.** Check the revisions again. Save the plan, inventories, queued run, project queue slot and request receipt together in MongoDB. Return `202 Accepted` and `Location: /v1/runs/{runId}`. A matching retry gets the same run. A conflicting request cannot replace an outstanding run.
4. **Dispatch.** The worker starts `HostedScan` as `review:<runId>`. On the transition to running, freeze the open finding versions for later [rechecks](06-agent-led-security-review.md#how-the-agent-verifies-a-fix). Retries use the accepted plan, not today's catalog or branch head.

## The frontend uses only HTTP

The browser imports no Python code and has no direct access to the worker, database or model. It reads project findings, [the scan queue](09-web-interface-and-api.md#local-scan-queue), run history, progress and published reports through FastAPI. Settings edits and CWE corrections never start scans.

### How the four views get their data

The following views describe the **full v1 design**. The [proposed triage API](11-decisions-and-delivery-plan.md#g16-the-v1-api-contract) is not a list of the current routes.

| View | Planned reads and actions |
| :---- | :---- |
| [**Findings**](09-web-interface-and-api.md#findings-inbox) | Query the project’s findings with filters and cursor. Load the unfiltered observation total separately for the pending badge. |
| [**Finding detail**](09-web-interface-and-api.md#finding-detail) | Fetch the finding, events and fix brief by ID. Use the resolve and reopen operations. The backend checks version and eligibility at commit. |
| [**Needs Review**](09-web-interface-and-api.md#needs-review) | List pending observations. Promote or dismiss by observation ID. Deferring closes the form locally. Refresh the count after a write. |
| [**Runs**](09-web-interface-and-api.md#runs-and-coverage) | Fetch the run list for summaries. Load one run by ID for coverage and gaps. Pass `runId` to the observation list when following a run’s queue link. |

### One write from the browser

For a manual decision such as [accepting risk](09-web-interface-and-api.md#resolve-and-reopen), send the displayed version, reason, review date and note. Reuse the key after a timeout. On a version conflict, preserve the note, reload the finding and obtain a new confirmation before sending a changed request with a new key. Verified repairs require no browser write.

### Build and serve independently

Mount the static files on the API origin. Reserve `/v1` for JSON, including errors. During development, test the views with mock HTTP responses and the API without a browser. Keep cross-origin requests disabled.

## The review engine contract

**Every review uses Conversational V5.** The [V4 defensive review prompt](https://github.com/st3fan/local-ai-code-review-results/blob/498377af4798a6e926aa5fb108fd5bed5c2db2e1/REVIEW_PROMPT_V4.md) supplies the method and [document structure](12-standard-review-documents.md). A user can choose a provider and model. A failure never switches either one.

The [review contract](../backend/codesec/review_contract.py) fixes the six stages and the internal review version, currently `5`. The [frozen plan](04-data-model.md#frozen-inputs-and-the-source-inventory) records which version ran. The worker checks the version before resuming a checkpoint. The browser and HTTP API have no version selector.

### What crosses the boundary

The Workflow takes a `ProjectJob` bound to the frozen plan and returns a `ScanRef`. [Pydantic AI runs inside Activities](06-agent-led-security-review.md#durable-agent-execution), not in Workflow code. The worker stores evidence and accepted edits in MongoDB rather than passing conversations through Temporal.

| Stage | Result checked by the worker |
| :---- | :---- |
| `read` | Acquire pinned source over anonymous Git. Only direct line reads issue evidence. Check the handoff and [seal the original excerpts and receipts](05-scheduling-and-recovery.md#when-does-recovery-need-github). |
| `assess` | Page through sealed evidence. Save seven assessment sections, the register and any explained omissions. |
| `observe` | Link each concern to a decision backed by primary evidence or explain its exclusion. |
| `classify` | If there are observations and a saved threat model, first interpret the private assumptions in a separate request. Rate each observation on the five-level scale independently of confidence, value and effort. |
| `consolidate` | Identify duplicates, groups, related work and prerequisites. If configured, request [CWE mapping](09-web-interface-and-api.md#use-configured-providers) for each canonical observation. |
| `report` | Prepare recommendations and an executive summary. Recheck eligible prior findings, reconcile the saved records and publish [one project report](04-data-model.md#publishing-a-review). |

Private interpretation, CWE mapping and repair checks have separate attempt records. DEBUG exposes attempt metadata, saved documents and Temporal event history, not raw model prompts or responses.

## Synthetic fixtures

[`examples.review`](../examples/review.py) produces a deterministic synthetic assessment or reconciled document set offline. [`examples.temporal_scan`](../examples/temporal_scan.py) uses a separate fixture queue to exercise the synthetic scan lifecycle in Temporal and MongoDB. Neither reviews a repository, contacts a model or offers another engine.

Use [report acceptance cases](11-decisions-and-delivery-plan.md#report-acceptance-cases) to test structure, integrity and completeness. Test the actual worker separately with simulated GitHub and provider responses, including interruptions before and after sealing. Keep any live quality measurements separate from deterministic tests.

[Previous 02](02-projects-evidence-and-findings.md) / [Design index](README.md) / [Next 04](04-data-model.md)
